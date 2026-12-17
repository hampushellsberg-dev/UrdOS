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
 * UrdOS tests: application and file structure, the procedures of TS 102 230-2 v17.5 clauses 6.6.2
 * to 6.6.7 step by step, held against TS 102 221 v18.4 clauses 8.1 to 8.6.
 *
 * Clause 4.5.4 of the test specification: a command of a step is to end with '90 00' unless the
 * step says otherwise. On T=0 a command that returns data ends with '61 XX' and the GET RESPONSE
 * that fetches the data ends with '90 00' (TS 102 221 v18.4 clause 7.3.1.1.4); get() does that.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
/* The first six bytes of both names: a partial DF name that matches the USIM and the ISIM. */
#define BOTH_APPLICATIONS "A00000008710"

/* ---- helpers ---- */

/*
 * A command on a channel, with the procedure bytes of T=0 handled as clause 7.3.1.1.5 has the
 * terminal handle them: after '6C XX' the same header again with P3 = 'XX', after '61 XX' a
 * GET RESPONSE for 'XX' bytes. The status word of the last command.
 */
static unsigned exchange(uint8_t channel, const uint8_t *apdu, size_t n)
{
    uint8_t command[URDOS_COMMAND_MAX];
    uint8_t get_response[5] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
    unsigned sw;

    if (n < 4u || n > sizeof(command)) {
        return 0u;
    }
    memcpy(command, apdu, n);
    if (channel < 4u) {
        command[0] = (uint8_t)(command[0] | channel);
    } else {
        command[0] = (uint8_t)(((command[0] & 0x80u) != 0u ? 0xC0u : 0x40u) | (uint8_t)(channel - 4u));
    }
    sw = run(command, n);
    if ((sw & 0xFF00u) == 0x6C00u && n == 5u) {
        command[4] = (uint8_t)(sw & 0xFFu);
        sw = run(command, n);
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        /* GET RESPONSE is of the class '0X' or '4X' of the same channel. */
        get_response[0] = (uint8_t)(command[0] & 0x7Fu);
        get_response[4] = (uint8_t)(sw & 0xFFu);
        sw = run(get_response, sizeof(get_response));
    }
    return sw;
}

static unsigned get_on(uint8_t channel, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];

    return exchange(channel, apdu, hex_bytes(hex, apdu, sizeof(apdu)));
}

static unsigned get(const char *hex)
{
    return get_on(0u, hex);
}

/* The value of a data object of the FCP template in `out`; its length, 0 when it is not there. */
static size_t fcp_value(uint8_t tag, const uint8_t **value)
{
    size_t i;

    if (out_len < 4u || out[0] != 0x62u || (size_t)out[1] + 4u != out_len) {
        return 0u;
    }
    for (i = 2u; i + 2u <= out_len - 2u && i + 2u + out[i + 1u] <= out_len - 2u; i += 2u + out[i + 1u]) {
        if (out[i] == tag) {
            *value = &out[i + 2u];
            return out[i + 1u];
        }
    }
    return 0u;
}

/* The file identifier in the FCP in `out`; 0 when it has none. */
static unsigned fcp_fid(void)
{
    const uint8_t *value = NULL;

    if (fcp_value(0x83u, &value) != 2u) {
        return 0u;
    }
    return ((unsigned)value[0] << 8) | value[1];
}

/* True when the FCP in `out` has this DF name (tag '84'). */
static bool fcp_names(const char *name_hex)
{
    const uint8_t *value = NULL;
    uint8_t name[16];
    size_t n = hex_bytes(name_hex, name, sizeof(name));

    return fcp_value(0x84u, &value) == n && memcmp(value, name, n) == 0;
}

/* The file size in the FCP in `out` (tag '80', two bytes here); 0 when it has none. */
static unsigned fcp_size(void)
{
    const uint8_t *value = NULL;

    if (fcp_value(0x80u, &value) != 2u) {
        return 0u;
    }
    return ((unsigned)value[0] << 8) | value[1];
}

/*
 * STATUS with P2 = '01' (Table 11.9): the DF name data object of the application. True when it
 * names this one.
 */
static bool status_names(uint8_t channel, const char *name_hex)
{
    char expected[48];

    if (get_on(channel, "80 F2 00 01 00") != 0x9000) {
        return false;
    }
    snprintf(expected, sizeof(expected), "84%02X%s", (unsigned)(strlen(name_hex) / 2u), name_hex);
    return data_is(expected);
}

/* SELECT by DF name with this P2 and a name given as bytes. */
static unsigned select_name(uint8_t p2, const uint8_t *name, size_t len)
{
    uint8_t apdu[5u + 16u] = { 0x00, 0xA4, 0x04, 0x00, 0x00 };

    if (len == 0u || len > 16u) {
        return 0u;
    }
    apdu[3] = p2;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], name, len);
    return exchange(0u, apdu, 5u + len);
}

/* SELECT by file identifier on the basic channel, with the FCP or without. */
static unsigned select_fid(uint16_t fid, bool with_fcp)
{
    uint8_t apdu[7] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x00, 0x00 };

    apdu[3] = with_fcp ? 0x04u : 0x0Cu;
    apdu[5] = (uint8_t)(fid >> 8);
    apdu[6] = (uint8_t)(fid & 0xFFu);
    return exchange(0u, apdu, sizeof(apdu));
}

/* The application identifier of the EF.DIR record in `out` (tag '4F' in the '61' template); its length, 0 when there is none. */
static size_t dir_record_aid(uint8_t *aid, size_t cap)
{
    size_t end;
    size_t i;

    if (out_len < 6u || out[0] != 0x61u || (size_t)out[1] + 2u > out_len - 2u) {
        return 0u;
    }
    end = 2u + out[1];
    for (i = 2u; i + 2u <= end && i + 2u + out[i + 1u] <= end; i += 2u + out[i + 1u]) {
        if (out[i] == 0x4Fu && out[i + 1u] <= cap) {
            memcpy(aid, &out[i + 2u], out[i + 1u]);
            return out[i + 1u];
        }
    }
    return 0u;
}

/*
 * The PIN of TS 102 230-2 v17.5 clause 4.5.3 is the level 1 key reference, PIN 1 here.
 * The image has it disabled, and VERIFY on a disabled PIN is '69 84', where clause
 * 4.5.4 asks '90 00' of the step. So the procedures that verify it start on a card
 * with PIN 1 enabled; that is stored, and lasts through the resets of the procedure.
 */
static void fresh_with_pin1_enabled(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
}

/* ---- TS 102 230-2 v17.5 clause 6.6.2: UICC application structure ---- */
static void test_application_structure(void)
{
    const uint8_t *value = NULL;
    uint8_t aid[255];
    size_t aid_len;
    uint8_t read[5] = { 0x00, 0xB2, 0x01, 0x04, 0x00 };

    fresh();
    /* Steps 1 to 3: EF.DIR, with its FCP. */
    urdos_card_reset(&card);
    CHECK_EQ_U(get("00 A4 00 04 02 2F00"), 0x9000);
    /* Step 4: record 1, as long as bytes 5 and 6 of the file descriptor say. */
    CHECK_EQ_U(fcp_value(0x82u, &value), 5);
    if (value == NULL) {
        return;
    }
    CHECK_EQ_U(value[2], 0x00);
    read[4] = value[3];
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK_EQ_U(out_len, (size_t)read[4] + 2u);
    /* Steps 5 and 6: the application that record names is selected and activated by that name. */
    aid_len = dir_record_aid(aid, sizeof(aid));
    CHECK_EQ_U(aid_len, 12);
    CHECK_EQ_U(select_name(0x0Cu, aid, aid_len), 0x9000);
    CHECK(status_names(0, USIM));
    /*
     * Steps 7 to 11: EF.PL and EF.ICCID. After the reset the MF is the current directory and has
     * no parent, so selection by identifier finds its children only: both are directly under it.
     */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    /* Steps 12 and 13: this image has DF.TELECOM, at '7F10' under the MF. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
}

/* ---- clause 6.6.3.2.2: transparent EF, run for each application with its file ---- */
static void transparent_procedure(const char *application, uint16_t fid)
{
    uint8_t whole[256];
    uint8_t read[5] = { 0x00, 0xB0, 0x00, 0x00, 0x00 };
    uint8_t name[16];
    unsigned size;

    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK_EQ_U(select_name(0x0Cu, name, hex_bytes(application, name, sizeof(name))), 0x9000);
    /* Step 3: the EF, with its FCP. */
    CHECK_EQ_U(select_fid(fid, true), 0x9000);
    size = fcp_size();
    CHECK(size >= 2u && size < 256u);
    if (size < 2u || size >= 256u) {
        return;
    }
    /* Step 4: READ is ALWays for EF_UST; for EF_DOMAIN it is PIN 1, which the image has disabled (clause 11.1.11.1). */
    /* Steps 5 and 6: as many bytes as tag '80' says. */
    read[4] = (uint8_t)size;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK_EQ_U(out_len, size + 2u);
    memcpy(whole, out, size);
    /* Steps 7 and 8: from offset 1, one byte fewer: Le bytes, the same ones. */
    read[3] = 0x01u;
    read[4] = (uint8_t)(size - 1u);
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == size + 1u && memcmp(out, &whole[1], size - 1u) == 0);
    /* Steps 9 and 10a: from offset 1, as many as the file has: on T=0, '6C' with Le - 1. */
    read[4] = (uint8_t)size;
    CHECK_EQ_U(run(read, sizeof(read)), 0x6C00u | (size - 1u));
    /* Step 10b is for T=1, which the ATR does not offer (TD1 names T=0 only). */
}

static void test_transparent_ef(void)
{
    /*
     * Clause 6.6.3.2.2.1 a): EF_UST of the USIM. c) names EF_IMPI of the ISIM; the image's
     * is the file whose access rule cannot be found, so EF_DOMAIN of the ISIM stands in.
     */
    transparent_procedure(USIM, 0x6F38u);
    transparent_procedure(ISIM, 0x6F03u);
}

/* ---- clause 6.6.3.2.3: linear fixed EF, run for each application with its file ---- */
static void linear_fixed_procedure(const char *application, uint16_t fid, const char *const *records, size_t count)
{
    const uint8_t *value = NULL;
    uint8_t read[5] = { 0x00, 0xB2, 0x01, 0x04, 0x00 };
    uint8_t name[16];
    unsigned size;
    size_t i;

    fresh_with_pin1_enabled();
    /* Steps 1 to 3. */
    urdos_card_reset(&card);
    CHECK_EQ_U(select_name(0x0Cu, name, hex_bytes(application, name, sizeof(name))), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 4 and 5: tag '80' is byte 6 of tag '82' (the record length) times byte 7 (the number of records). */
    CHECK_EQ_U(select_fid(fid, true), 0x9000);
    size = fcp_size();
    CHECK_EQ_U(fcp_value(0x82u, &value), 5);
    if (value == NULL) {
        return;
    }
    CHECK_EQ_U(value[2], 0x00);
    CHECK_EQ_U(size, (unsigned)value[3] * value[4]);
    CHECK_EQ_U(value[4], count);
    /* Steps 6 and 7: record 1 in absolute mode, as long as byte 6 says. */
    read[4] = value[3];
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(data_is(records[0]));
    /*
     * Steps 8 and 9: NEXT up to the record that byte 7 numbers. The absolute read left the record
     * pointer as it was, not set (TS 102 221 v18.4 clause 11.1.5.1), so the first NEXT reads record 1.
     */
    read[2] = 0x00u;
    read[3] = 0x02u;
    for (i = 0u; i < count; i++) {
        CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
        CHECK(data_is(records[i]));
    }
    /* Steps 10 and 11: one NEXT more is '6A 83', record not found: byte 7 was the number. */
    CHECK_EQ_U(run(read, sizeof(read)), 0x6A83);
}

static void test_linear_fixed_ef(void)
{
    static const char *const FDN[] = { "1111111111", "2222222222" };
    static const char *const LF_1[] = {
        "A0A1A2B0B1B2A0A1A2A0A1A2FFA0A1A2A3A4A5A6",
        "B0B1B2A0A1A2A0A1A2B0B1B2FFB0B1B2B3B4B5B6",
        "B0B1B2A0A1A2B0B1B2A0A1A2FFC0C1C2C3C4C5C6",
        "A0A1A2B0B1B2B0B1B2B0B1B2FFD0D1D2D3D4D5D6",
    };
    static const char *const IMPU[] = { "A0A1A2B0B1B2A0A1A2A0", "B0B1B2A0A1A2A0A1A2B0", "B0B1B2A0A1A2B0B1B2A0", "A0A1A2B0B1B2B0B1B2B0" };

    /*
     * Clause 6.6.3.2.3.1 a): EF_FDN of the USIM. The image's has two records of 5 bytes, not the
     * four of clause 6.6.3.2.3.2; EF_LF_1 ('6F0B', clause 4.5.2.2.3) has those four as its first
     * ten bytes and is run as well. c): EF_IMPU of the ISIM.
     */
    linear_fixed_procedure(USIM, 0x6F3Bu, FDN, 2u);
    linear_fixed_procedure(USIM, 0x6F0Bu, LF_1, 4u);
    linear_fixed_procedure(ISIM, 0x6F04u, IMPU, 4u);
}

/* ---- clause 6.6.3.2.4: cyclic EF ---- */
static void test_cyclic_ef(void)
{
    const uint8_t *value = NULL;
    uint8_t read[5] = { 0x00, 0xB2, 0x00, 0x02, 0x00 };
    uint8_t update[5u + 255u] = { 0x00, 0xDC, 0x00, 0x03, 0x00 };
    uint8_t length;
    size_t i;

    /* Clause 6.6.3.2.4.1 a): EF_ICI of the USIM, four records (clause 6.6.3.2.4.2). */
    fresh_with_pin1_enabled();
    /* Steps 1 to 4. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(get("00 A4 00 04 02 6F80"), 0x9000);
    CHECK_EQ_U(fcp_value(0x82u, &value), 5);
    if (value == NULL) {
        return;
    }
    CHECK_EQ_U(value[0] & 0x07u, 0x06); /* cyclic structure, Table 11.5 */
    CHECK_EQ_U(value[2], 0x00);
    CHECK_EQ_U(value[4], 4);
    length = value[3];
    read[4] = length;
    update[4] = length;
    for (i = 0u; i < length; i++) {
        update[5u + i] = 0xFFu;
    }
    /* Steps 5 and 6: NEXT with no record pointer is record 1. */
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x01", 3) == 0);
    /* Steps 7 and 8: PREVIOUS from record 1 is the last record. */
    read[3] = 0x03u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x04", 3) == 0);
    /* Steps 9 and 10: NEXT from the last record is record 1. */
    read[3] = 0x02u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x01", 3) == 0);
    /* Steps 11 and 12. */
    read[3] = 0x03u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x04", 3) == 0);
    /* Step 13: PREVIOUS writes the oldest record, which becomes record 1 (TS 102 221 v18.4 clause 11.1.6.1). */
    CHECK_EQ_U(run(update, 5u + length), 0x9000);
    /* Steps 14 and 15: record 1 in absolute mode is the new data. */
    read[2] = 0x01u;
    read[3] = 0x04u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, &update[5], length) == 0);
    /*
     * Steps 16 and 17: the update left the record pointer on record 1 and the absolute read did
     * not move it, so PREVIOUS is the last record: what was the second last before the update.
     */
    read[2] = 0x00u;
    read[3] = 0x03u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x03", 3) == 0);
    /* Steps 18 to 23: absolute, current and next updates are '69 81', incompatible with the file structure. */
    update[2] = 0x01u;
    update[3] = 0x04u;
    CHECK_EQ_U(run(update, 5u + length), 0x6981);
    update[2] = 0x00u;
    CHECK_EQ_U(run(update, 5u + length), 0x6981);
    update[3] = 0x02u;
    CHECK_EQ_U(run(update, 5u + length), 0x6981);
    /*
     * The refused updates left the record pointer where it was (TS 102 221 v18.4 clause 8.2.2.3),
     * and the records are in the order clause 8.2.2.3 gives: the newest is record 1.
     */
    read[2] = 0x00u;
    read[3] = 0x04u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x03", 3) == 0);
    read[2] = 0x02u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x01", 3) == 0);
    read[2] = 0x03u;
    CHECK_EQ_U(run(read, sizeof(read)), 0x9000);
    CHECK(out_len == length + 2u && memcmp(out, "\x00\x00\x02", 3) == 0);
}

/*
 * ---- clause 6.6.5.1: SELECT by file identifier, and clause 6.6.5.2: by path ----
 * Step 17 of clause 6.6.5.1 and step 4 of clause 6.6.5.2 name the files of Figure 8.4 of
 * TS 102 221 v18.4 by the files of the card. Where the image lacks one the notes let another
 * stand in: EF2 is EF.ARR of DF.TELECOM (note 1: no EF_ADN), EF3 is EF_IMSI (note 3: no EF_AD).
 * DF4 is a DF under ADF1 in Figure 8.4, and DF_PHONEBOOK is one at the USIM ADF level (TS 31.102
 * v19.5 clause 4.3); the image has DF_PHONEBOOK under DF.TELECOM only, so DF_GSM-ACCESS ('5F3B',
 * the DF beside it in clause 4.3) is DF4 and its EF_Kc ('4F20') is EF5 (note 2).
 */
typedef struct {
    const char *name;
    const char *from_mf; /* the identifiers selected one after the other from the MF */
    uint16_t fid;        /* the identifier a selection names it by */
    uint16_t directory;  /* the current directory once it is selected: itself, or the parent of an EF */
} figure_file;

static const figure_file FIGURE_FILES[] = {
    { "MF", "", 0x3F00u, 0x3F00u },
    { "ADF1", "7FFF", 0x7FFFu, 0x7FFFu },
    { "DF1", "7F10", 0x7F10u, 0x7F10u },
    { "DF4", "7FFF 5F3B", 0x5F3Bu, 0x5F3Bu },
    { "EF1", "2FE2", 0x2FE2u, 0x3F00u },
    { "EF2", "7F10 6F06", 0x6F06u, 0x7F10u },
    { "EF3", "7FFF 6F07", 0x6F07u, 0x7FFFu },
    { "EF5", "7FFF 5F3B 4F20", 0x4F20u, 0x5F3Bu },
    { "EF-DIR", "2F00", 0x2F00u, 0x3F00u },
};

/* The image's file for a name of Figure 8.4; NULL for one the procedure gives no file. */
static const figure_file *figure_file_named(const char *name, size_t len)
{
    size_t i;

    for (i = 0u; i < sizeof(FIGURE_FILES) / sizeof(FIGURE_FILES[0]); i++) {
        if (strlen(FIGURE_FILES[i].name) == len && strncmp(FIGURE_FILES[i].name, name, len) == 0) {
            return &FIGURE_FILES[i];
        }
    }
    return NULL;
}

/* Select a file of the figure from the MF down, by identifier (clause 4.5.4 of the test specification). */
static bool select_from_mf(const figure_file *file)
{
    uint8_t fids[16];
    size_t n = hex_bytes(file->from_mf, fids, sizeof(fids));
    size_t i;
    bool ok = run_hex("00 A4 00 0C 02 3F00") == 0x9000;

    for (i = 0u; i + 1u < n; i += 2u) {
        ok = select_fid((uint16_t)((fids[i] << 8) | fids[i + 1u]), false) == 0x9000 && ok;
    }
    return ok;
}

/* True when the FCP in `out` is that of this identifier, or for '7FFF' that of the USIM. */
static bool fcp_is_fid(uint16_t fid)
{
    return (fid == 0x7FFFu) ? fcp_names(USIM) : fcp_fid() == fid;
}

/*
 * True when the FCP in `out` is that of the file, and the current directory is then the file or
 * the parent of the EF (TS 102 221 v18.4 clause 8.4.1, RQ08_0402).
 */
static bool selected(const figure_file *file)
{
    return fcp_is_fid(file->fid) && get("80 F2 00 00 00") == 0x9000 && fcp_is_fid(file->directory);
}

/* The next name of a list of names separated by spaces; its length, 0 at the end. */
static size_t next_name(const char **at)
{
    size_t len = 0u;

    while (**at == ' ') {
        (*at)++;
    }
    while ((*at)[len] != '\0' && (*at)[len] != ' ' && (*at)[len] != '|') {
        len++;
    }
    return len;
}

/* TS 102 221 v18.4 Table 8.1, whole. */
static const struct {
    const char *last;
    const char *valid;
} TABLE_8_1[] = {
    { "MF", "ADF1 DF1 EF1 EF-DIR" },
    { "DF1", "MF ADF1 EF2" },
    { "ADF1", "MF DF3 DF4 EF3" },
    { "DF3", "MF ADF1 DF4 DF5 EF4" },
    { "DF4", "MF ADF1 DF3 EF5 EF6" },
    { "DF5", "MF ADF1 DF3 EF7" },
    { "EF1", "MF ADF1 DF1 EF-DIR" },
    { "EF2", "MF ADF1 DF1" },
    { "EF3", "MF ADF1 DF3 DF4" },
    { "EF4", "MF ADF1 DF3 DF4 DF5" },
    { "EF5", "MF ADF1 DF3 DF4 EF6" },
    { "EF6", "MF ADF1 DF3 DF4 EF5" },
    { "EF7", "MF ADF1 DF3 DF5" },
};

static void test_select_by_file_id(void)
{
    const figure_file *last;
    const figure_file *valid;
    const char *at;
    size_t done = 0u;
    size_t len;
    size_t i;

    fresh();
    /* Steps 1 and 2: ADF1 is the USIM. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 and 4: the current directory is the ADF; its FCP names it by '84' and has no '83'. */
    CHECK_EQ_U(get("80 F2 00 00 00"), 0x9000);
    CHECK(fcp_names(USIM));
    CHECK_EQ_U(fcp_fid(), 0);
    /* Steps 5 and 6: no current EF. */
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6986);
    /* Steps 7 and 8: EF3 (EF_IMSI for EF_AD) is the current EF. */
    CHECK_EQ_U(get("00 A4 00 04 02 6F07"), 0x9000);
    CHECK_EQ_U(fcp_fid(), 0x6F07);
    /* Steps 9 and 10: and the ADF is still the current directory. */
    CHECK_EQ_U(get("80 F2 00 00 00"), 0x9000);
    CHECK(fcp_names(USIM));
    /*
     * Steps 11 to 16: each line of Table 8.1 whose last selected file the procedure gives a file,
     * and in it each valid selection that has one. The last selected file is selected from the MF
     * down; the valid selection by its identifier, with the FCP and then STATUS to see which
     * file it was and which directory that left current.
     */
    for (i = 0u; i < sizeof(TABLE_8_1) / sizeof(TABLE_8_1[0]); i++) {
        last = figure_file_named(TABLE_8_1[i].last, strlen(TABLE_8_1[i].last));
        if (last == NULL) {
            continue;
        }
        for (at = TABLE_8_1[i].valid; (len = next_name(&at)) != 0u; at += len) {
            valid = figure_file_named(at, len);
            if (valid == NULL) {
                continue;
            }
            CHECK(select_from_mf(last));
            if (select_fid(valid->fid, true) != 0x9000 || !selected(valid)) {
                printf("FAILED %s:%d: Table 8.1, from %s the selection of %s\n", __FILE__, __LINE__, last->name, valid->name);
                urdos_test_failures++;
            }
            urdos_test_checks++;
            done++;
        }
    }
    CHECK_EQ_U(done, 26);
}

/* TS 102 221 v18.4 Table 8.2, whole. The examples of a line are separated by '|'. */
static const struct {
    const char *last; /* "any", or the last selected DF */
    bool from_mf;     /* the beginning of the path: the MF, or the current DF */
    const char *examples;
} TABLE_8_2[] = {
    { "any", true, "EF1|EF-DIR|DF1|DF1 EF2" },
    { "any", true, "7FFF DF3|7FFF DF3 EF4|7FFF DF3 DF5|7FFF DF3 DF5 EF7|7FFF DF4|7FFF DF4 EF5|7FFF DF4 EF6|7FFF EF3" },
    { "DF1", false, "EF2" },
    { "DF3", false, "DF5|DF5 EF7|EF4" },
    { "DF4", false, "EF5|EF6" },
    { "DF5", false, "EF7" },
};

/* The DFs of the figure the procedure gives a file, for a line whose last selected DF is "any". */
static const char *const ANY_DF[] = { "MF", "ADF1", "DF1", "DF4" };

/* Select one example of Table 8.2 by path; false when it names a file the procedure gives none. */
static bool select_example(const figure_file *last, bool from_mf, const char *example, size_t example_len, size_t *done)
{
    uint8_t apdu[5u + 16u] = { 0x00, 0xA4, 0x08, 0x04, 0x00 };
    const figure_file *file = NULL;
    const char *at = example;
    size_t n = 0u;
    size_t len;

    while (at < example + example_len && (len = next_name(&at)) != 0u && n < 16u) {
        uint16_t fid;

        if (len == 4u && strncmp(at, "7FFF", 4u) == 0) {
            fid = 0x7FFFu;
        } else {
            file = figure_file_named(at, len);
            if (file == NULL) {
                return false;
            }
            fid = file->fid;
        }
        apdu[5u + n] = (uint8_t)(fid >> 8);
        apdu[6u + n] = (uint8_t)(fid & 0xFFu);
        n += 2u;
        at += len;
    }
    if (file == NULL) {
        return false;
    }
    apdu[2] = from_mf ? 0x08u : 0x09u;
    apdu[4] = (uint8_t)n;
    /* Steps 6 to 8. */
    CHECK(select_from_mf(last));
    if (exchange(0u, apdu, 5u + n) != 0x9000 || !selected(file)) {
        printf("FAILED %s:%d: Table 8.2, from %s the path %.*s\n", __FILE__, __LINE__, last->name, (int)example_len, example);
        urdos_test_failures++;
    }
    urdos_test_checks++;
    (*done)++;
    return true;
}

static void test_select_by_path(void)
{
    const figure_file *last;
    const char *at;
    const char *end;
    size_t done = 0u;
    size_t i;
    size_t j;

    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 to 8: each line of Table 8.2, each example that names files the procedure gives. */
    for (i = 0u; i < sizeof(TABLE_8_2) / sizeof(TABLE_8_2[0]); i++) {
        for (at = TABLE_8_2[i].examples; *at != '\0'; at = (*end == '|') ? end + 1 : end) {
            end = strchr(at, '|');
            if (end == NULL) {
                end = at + strlen(at);
            }
            if (strcmp(TABLE_8_2[i].last, "any") != 0) {
                last = figure_file_named(TABLE_8_2[i].last, strlen(TABLE_8_2[i].last));
                if (last != NULL) {
                    (void)select_example(last, TABLE_8_2[i].from_mf, at, (size_t)(end - at), &done);
                }
                continue;
            }
            for (j = 0u; j < sizeof(ANY_DF) / sizeof(ANY_DF[0]); j++) {
                last = figure_file_named(ANY_DF[j], strlen(ANY_DF[j]));
                (void)select_example(last, TABLE_8_2[i].from_mf, at, (size_t)(end - at), &done);
            }
        }
    }
    CHECK_EQ_U(done, 30);
    /*
     * RQ08_0408, which step 8 names, has four restrictions of clause 8.4.2 for the terminal.
     * The three paths below find no file: '6A 82'. A path from the MF that passes the current
     * DF is answered as Table 8.2 has it for "any" last selected DF, in the loop above.
     */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 3F00 2FE2"), 0x6A82); /* '3F00' at the beginning of a path from the MF */
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 7FFF 6F07"), 0x6A82); /* '7FFF' at the beginning of a path from the current DF */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 09 0C 04 7F10 6F06"), 0x6A82); /* the current DF at the beginning of a path from it */
    /* The fourth, an empty data field, is '6A 87': Lc inconsistent with P1 and P2. */
    CHECK_EQ_U(run_hex("00 A4 08 0C"), 0x6A87);
    CHECK_EQ_U(run_hex("00 A4 09 0C"), 0x6A87);
}

/* ---- clause 6.6.5.3: short file identifier ---- */
static void test_short_file_identifier(void)
{
    const uint8_t *value = NULL;

    fresh();
    /* Steps 1 to 3: EF_SFI is EF_IMSI, SFI '07'. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(get("00 A4 00 04 02 6F07"), 0x9000);
    /* Step 4: tag '88' gives the SFI in b8 to b4 (TS 102 221 v18.4 clause 11.1.1.4.8): '38'. */
    CHECK_EQ_U(fcp_value(0x88u, &value), 1);
    CHECK(value != NULL && value[0] == 0x38u);
    /* The SFI reaches the file (clause 8.4.3): READ BINARY with SFI 7 from the ADF. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
}

/* ---- clause 6.6.6.1.1: SELECT by DF name ---- */
static void test_select_by_df_name(void)
{
    const uint8_t *value = NULL;
    uint8_t aids[8][16];
    size_t lengths[8];
    size_t count = 0u;
    size_t records;
    size_t i;
    size_t j;
    unsigned sw;
    uint8_t read[5] = { 0x00, 0xB2, 0x00, 0x02, 0x00 };
    uint8_t aid[255];

    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK_EQ_U(get("00 A4 00 04 02 2F00"), 0x9000);
    CHECK_EQ_U(fcp_value(0x82u, &value), 5);
    if (value == NULL) {
        return;
    }
    read[4] = value[3];
    records = value[4];
    /* Steps 3 to 5: NEXT to the end of the file; each '4F' at most 16 bytes, and no two the same. */
    while ((sw = run(read, sizeof(read))) == 0x9000 && count < 8u) {
        size_t n = dir_record_aid(aid, sizeof(aid));

        CHECK(n >= 1u && n <= 16u);
        if (n < 1u || n > 16u) {
            break;
        }
        for (j = 0u; j < count; j++) {
            CHECK(lengths[j] != n || memcmp(aids[j], aid, n) != 0);
        }
        memcpy(aids[count], aid, n);
        lengths[count] = n;
        count++;
    }
    /* The end of the file: NEXT on the last record of a linear fixed EF is '6A 83'. */
    CHECK_EQ_U(sw, 0x6A83);
    CHECK_EQ_U(count, records);
    CHECK_EQ_U(count, 2);
    /* Steps 6 to 9: each application by its name, after a reset; its FCP is that of a DF and has the name. */
    for (i = 0u; i < count; i++) {
        urdos_card_reset(&card);
        CHECK_EQ_U(select_name(0x04u, aids[i], lengths[i]), 0x9000);
        CHECK(fcp_value(0x82u, &value) >= 1u && (value[0] == 0x38u || value[0] == 0x78u));
        CHECK(fcp_value(0x84u, &value) == lengths[i] && memcmp(value, aids[i], lengths[i]) == 0);
    }
}

/*
 * The ATR offers selection by partial DF name in the card data
 * service object (tag '31') and in the card capabilities object
 * (tag '73'), TS 102 221 v18.4 clause 8.5.1.2; the bits are those.
 */
static bool atr_offers_partial_name(void)
{
    uint8_t atr[URDOS_ATR_MAX];

    /* The historical bytes of a plain image (no TB3, core/src/card.c): '80', '31' the card service data, '73' the capabilities. */
    return urdos_card_atr(&card, atr, sizeof(atr)) == 14u && atr[7] == 0x31u && (atr[8] & 0x40u) != 0u && atr[9] == 0x73u &&
           (atr[10] & 0x40u) != 0u;
}

/* ---- clause 6.6.6.1.2.3: SELECT by partial DF name, procedure 1, for each application ---- */
static void partial_name_procedure_1(const char *chosen)
{
    uint8_t name[16];
    bool offered;

    fresh();
    /* Step 1. */
    urdos_card_reset(&card);
    offered = atr_offers_partial_name();
    /* Steps 2 and 3. */
    CHECK_EQ_U(select_name(0x0Cu, name, hex_bytes(chosen, name, sizeof(name))), 0x9000);
    urdos_card_reset(&card);
    /* Steps 4 and 5: "last occurrence" ('01' in b2 b1 of P2), with a name that matches both applications. */
    if (offered) {
        CHECK_EQ_U(get("00 A4 04 05 06 " BOTH_APPLICATIONS), 0x9000);
        CHECK(fcp_names(chosen));
        CHECK(status_names(0, chosen));
    } else {
        CHECK_EQ_U(get("00 A4 04 05 06 " BOTH_APPLICATIONS), 0x6A86);
    }
}

/* ---- clause 6.6.6.1.2.5: SELECT by partial DF name, procedure 3, for each application ---- */
static void partial_name_procedure_3(const char *chosen)
{
    uint8_t name[16];

    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK(atr_offers_partial_name());
    /* Steps 3 and 4. */
    CHECK_EQ_U(select_name(0x0Cu, name, hex_bytes(chosen, name, sizeof(name))), 0x9000);
    urdos_card_reset(&card);
    /* Steps 5 and 6. */
    CHECK_EQ_U(get("00 A4 04 05 06 " BOTH_APPLICATIONS), 0x9000);
    CHECK(fcp_names(chosen));
    /*
     * "Even if it was during a previous card session" (clause 8.5.1.2): a card session also
     * ends with a deactivation (TS 102 221 v18.4 clause 3.1), which is urdos_card_power_off()
     * and urdos_card_power_on() here, as the host port maps the reader's power to them. A
     * card made again (power_cycle(): a board after a loss of power) keeps nothing in RAM.
     */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(get("00 A4 04 05 06 " BOTH_APPLICATIONS), 0x9000);
    CHECK(fcp_names(chosen));
}

static void test_select_by_partial_df_name(void)
{
    /* The ISIM is the application that "first" would not give, so it tells "last" apart. */
    partial_name_procedure_1(USIM);
    partial_name_procedure_1(ISIM);
    partial_name_procedure_3(USIM);
    partial_name_procedure_3(ISIM);
}

/* ---- clause 6.6.6.2: application session activation ---- */
static void test_session_activation(void)
{
    fresh();
    /* Steps 1 to 3. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 4 and 5. */
    CHECK(status_names(0, USIM));
}

/* ---- clause 6.6.6.3.3: application session termination, procedure 1 ---- */
static void test_termination_1(void)
{
    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 to 5: the image has a second application, the ISIM. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK(status_names(0, ISIM));
    /* The USIM's session ended on the channel: '7FFF' is the ISIM now. */
    CHECK_EQ_U(get("00 A4 00 04 02 7FFF"), 0x9000);
    CHECK(fcp_names(ISIM));
}

/* ---- clause 6.6.6.3.5: application session termination, procedure 3 ---- */
static void test_termination_3(void)
{
    uint8_t mf[URDOS_RESPONSE_MAX + 2u];
    size_t mf_len;

    fresh();
    /* The FCP of the MF, as SELECT gives it. */
    CHECK_EQ_U(get("00 A4 00 04 02 3F00"), 0x9000);
    mf_len = out_len;
    memcpy(mf, out, out_len);
    /* Steps 1 to 3: termination is '10' in b7 b6 of P2 (Table 11.2). */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 4C 0C " USIM), 0x9000);
    /* Steps 4 and 5: STATUS gives the FCP of the MF, the current directory after the ATR (clause 8.5.3). */
    CHECK_EQ_U(get("80 F2 00 00 00"), 0x9000);
    CHECK(out_len == mf_len && memcmp(out, mf, mf_len) == 0);
    /* Steps 6 and 7: no current EF. */
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6986);
    /* Steps 8 and 9: no application, so '7FFF' is no file: '6A 82', file not found. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);
    /* And no DF name for STATUS to give: '69 00'. */
    CHECK_EQ_U(run_hex("80 F2 00 01 00"), 0x6900);
}

/* ---- clause 6.6.6.3.6: application session termination, procedure 4 ---- */
static void test_termination_4(void)
{
    fresh();
    /* Steps 1 to 4. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(status_names(0, USIM));
    /* Steps 5 to 7: after the reset the current directory is not the application, it is the MF. */
    urdos_card_reset(&card);
    CHECK_EQ_U(get("80 F2 00 00 00"), 0x9000);
    CHECK(!fcp_names(USIM));
    CHECK_EQ_U(fcp_fid(), 0x3F00);
    CHECK_EQ_U(run_hex("80 F2 00 01 00"), 0x6900); /* no application: no DF name */
}

/* ---- clause 6.6.6.3.7: application session termination, procedure 5 ---- */
static void test_termination_5(void)
{
    char close[16];
    uint8_t a;
    uint8_t b;

    fresh();
    /* Steps 1 to 3. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out_len, 3);
    a = out[0];
    CHECK(a != 0u);
    /* Steps 4 to 6. */
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(status_names(a, USIM));
    /* Steps 7 to 10: the channel closed, a new one has no application, and the MF. */
    snprintf(close, sizeof(close), "00 70 80 %02X", a);
    CHECK_EQ_U(run_hex(close), 0x9000);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out_len, 3);
    b = out[0];
    CHECK(b != 0u);
    CHECK_EQ_U(get_on(b, "80 F2 00 00 00"), 0x9000);
    CHECK(!fcp_names(USIM));
    CHECK_EQ_U(fcp_fid(), 0x3F00);
}

/* ---- clause 6.6.6.4: application session reset ---- */
static void test_session_reset(void)
{
    /* EF_TRANSPARENT is EF_IMSI, whose READ condition is PIN 1; the image has no EF_LOCI. */
    fresh_with_pin1_enabled();
    /* Steps 1 to 6. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    /* Steps 7 and 8. */
    CHECK(status_names(0, USIM));
    /* Steps 9 and 10: the active application selected again with activation. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* The application is active still, and the ADF is the current directory with no current EF (clause 8.4.1). */
    CHECK(status_names(0, USIM));
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x6986);
}

/* ---- clause 6.6.7.3: reservation of file identifiers, procedure 1 ---- */
static void test_reserved_fid(void)
{
    const uint8_t *value = NULL;
    uint8_t name[16];
    size_t name_len;

    fresh();
    /* Steps 1 and 2. */
    urdos_card_reset(&card);
    CHECK_EQ_U(get("00 A4 04 04 0C " USIM), 0x9000);
    name_len = fcp_value(0x84u, &value);
    CHECK(name_len >= 1u && name_len <= sizeof(name));
    if (name_len < 1u || name_len > sizeof(name)) {
        return;
    }
    memcpy(name, value, name_len);
    /* Steps 3 and 4: '7FFF' is the ADF of the active application, by the same name. */
    CHECK_EQ_U(get("00 A4 00 04 02 7FFF"), 0x9000);
    CHECK(fcp_value(0x84u, &value) == name_len && memcmp(value, name, name_len) == 0);
}

void test_conf_files(void)
{
    test_application_structure();
    test_transparent_ef();
    test_linear_fixed_ef();
    test_cyclic_ef();
    test_select_by_file_id();
    test_select_by_path();
    test_short_file_identifier();
    test_select_by_df_name();
    test_select_by_partial_df_name();
    test_session_activation();
    test_termination_1();
    test_termination_3();
    test_termination_4();
    test_termination_5();
    test_session_reset();
    test_reserved_fid();
}
