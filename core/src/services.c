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
 * UrdOS: the service tables of the network access applications, as this build's functions
 * leave them. The profile package format has the eUICC clear in EF UST and EF IST each
 * service "not supported (and not indicated as required)" (TCA eUICC Profile Package v3.4.1,
 * the module at ef-ust of PE-USIM and ef-ist of PE-ISIM); the services and the function each
 * waits for are tools/data/uicc_services.tsv, generated into uicc_services.inc.
 */
#include <string.h>

#include "internal.h"
#include "urdos/features.h"
#include "urdos/fs.h"
#include "urdos/services.h"

/*
 * TS 101 220 v19 Table E.1 (page 29), whole: the RID of 3GPP 'A000000087' and the 3G application codes. A USIM is
 * every code whose application TS 31.102 v19.5 defines as one: '1002' 3GPP USIM; '1008' USIM-INI and '1009' USIM-RN
 * (Annex L: they "include at least all mandatory files defined for a USIM"); '100B' 3GPP USIM (non-IMSI SUPI Type)
 * (Annex N: "a regular USIM application"). '1004' is the ISIM. No network access application of this card: '1001' 3GPP
 * UICC (no application defined), '1003' USIM toolkit, '1005' (U)SIM API, '1006' ISIM API and '1007' Contact Manager
 * API for Java Card, and '100C' SSIM (TS 31.105, core/src/ssim.c tells it by its own code). '100A' is the HPSIM (TS
 * 31.104 v19.0.0 clause 5.1.1.1: "a PIX value starting with '3G application code' ='100A'"), a kind of its own.
 */
#define NAA_RID_LENGTH 5u
#define NAA_CODE_LENGTH 7u
static const uint8_t NAA_RID[NAA_RID_LENGTH] = { 0xA0, 0x00, 0x00, 0x00, 0x87 };
static const uint16_t NAA_USIM_CODES[] = { 0x1002u, 0x1008u, 0x1009u, 0x100Bu };
#define NAA_ISIM_CODE 0x1004u
#define NAA_HPSIM_CODE 0x100Au

typedef struct {
    uint16_t service;  /* 1 is b1 of the first byte */
    uint16_t function; /* URDOS_FUNCTION_*: what the service waits for */
} urdos_service_rule;

#include "uicc_services.inc"

/* The bytes of the longest list (EF UST's; the others are shorter); a table longer than that has no service this build knows of past it. */
#define TABLE_BYTES (((URDOS_UST_SERVICES > URDOS_IST_SERVICES) ? URDOS_UST_SERVICES : URDOS_IST_SERVICES) + 7u) / 8u
_Static_assert(URDOS_PST_SERVICES <= URDOS_UST_SERVICES && URDOS_PROSE5G_ST_SERVICES <= URDOS_UST_SERVICES, "the longest list");
/*
 * The USIM's ProSe service tables (TS 31.102 v19.5 clauses 4.4.8.11 and 4.4.13.2, Annex G): EF PST '4F10' in DF ProSe
 * '5F90', EF 5G_PROSE_ST '4F01' in DF 5G_ProSe '5FF0'. "Coding: Same as coding of USIM Service Table."
 */
#define DF_PROSE 0x5F90u
#define FID_PST 0x4F10u
#define DF_PROSE_5G 0x5FF0u
#define FID_PROSE_5G_ST 0x4F01u

urdos_naa urdos_naa_of(const urdos_fs *fs, urdos_node adf)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t len = urdos_fs_df_name(fs, adf, name);

    uint16_t code;

    if (len < NAA_CODE_LENGTH || memcmp(name, NAA_RID, NAA_RID_LENGTH) != 0) {
        return URDOS_NAA_OTHER;
    }
    code = (uint16_t)(((uint16_t)name[NAA_RID_LENGTH] << 8) | name[NAA_RID_LENGTH + 1u]);
    for (size_t i = 0u; i < sizeof(NAA_USIM_CODES) / sizeof(NAA_USIM_CODES[0]); i++) {
        if (code == NAA_USIM_CODES[i]) {
            return URDOS_NAA_USIM;
        }
    }
    if (code == NAA_HPSIM_CODE) {
        return URDOS_NAA_HPSIM;
    }
    return (code == NAA_ISIM_CODE) ? URDOS_NAA_ISIM : URDOS_NAA_OTHER;
}

/*
 * Clear the services of one table whose function is not in functions. Only a transparent EF is a table. *changed says
 * whether a bit the content had set was cleared.
 */
static bool settle_table(urdos_fs *fs, urdos_node table, const urdos_service_rule *rules, size_t count, uint16_t functions, bool *changed)
{
    urdos_file_info info;
    uint8_t content[TABLE_BYTES];
    uint8_t before[TABLE_BYTES];
    uint32_t used;
    size_t i;

    *changed = false;
    if (table == URDOS_NODE_NONE || !urdos_fs_info(fs, table, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || info.size == 0u) {
        return true;
    }
    used = (info.size < (uint32_t)sizeof(content)) ? info.size : (uint32_t)sizeof(content);
    if (!urdos_fs_read(fs, table, 0u, content, used)) {
        return false;
    }
    memcpy(before, content, used);
    for (i = 0u; i < count; i++) {
        uint32_t at = (uint32_t)(rules[i].service - 1u) / 8u;

        /* A service past the end of the file is not in the table: the file keeps its size. */
        if ((functions & rules[i].function) == 0u && at < used) {
            content[at] = (uint8_t)(content[at] & ~(1u << ((rules[i].service - 1u) % 8u)));
        }
    }
    if (memcmp(before, content, used) == 0) {
        return true;
    }
    *changed = true;
    return urdos_fs_write(fs, table, 0u, content, used);
}

/* The service tables of an application: EF UST, EF PST and EF 5G_PROSE_ST of a USIM, EF IST of an ISIM. */
#define TABLES_PER_APP 3u

typedef struct {
    urdos_node node;
    const urdos_service_rule *rules;
    size_t count;
} service_table;

static size_t tables_of(const urdos_fs *fs, urdos_node adf, service_table tables[TABLES_PER_APP])
{
    switch (urdos_naa_of(fs, adf)) {
    case URDOS_NAA_USIM:
        tables[0].node = urdos_fs_child(fs, adf, URDOS_FID_UST);
        tables[0].rules = ust_rules;
        tables[0].count = sizeof(ust_rules) / sizeof(ust_rules[0]);
        tables[1].node = urdos_fs_child(fs, urdos_fs_child(fs, adf, DF_PROSE), FID_PST);
        tables[1].rules = pst_rules;
        tables[1].count = sizeof(pst_rules) / sizeof(pst_rules[0]);
        tables[2].node = urdos_fs_child(fs, urdos_fs_child(fs, adf, DF_PROSE_5G), FID_PROSE_5G_ST);
        tables[2].rules = prose5g_st_rules;
        tables[2].count = sizeof(prose5g_st_rules) / sizeof(prose5g_st_rules[0]);
        return 3u;
    case URDOS_NAA_ISIM:
        tables[0].node = urdos_fs_child(fs, adf, URDOS_FID_IST);
        tables[0].rules = ist_rules;
        tables[0].count = sizeof(ist_rules) / sizeof(ist_rules[0]);
        return 1u;
    case URDOS_NAA_HPSIM:
        /* TS 31.104 v19.0.0 clause 4.2: three EFs, no service table. */
    case URDOS_NAA_OTHER:
    default:
        return 0u;
    }
}

bool urdos_services_settle_tables(urdos_fs *fs, const urdos_features *features, urdos_node *cleared, size_t cap, size_t *count)
{
    urdos_node adf;

    *count = 0u;
    for (adf = urdos_fs_next_adf(fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE; adf = urdos_fs_next_adf(fs, adf)) {
        service_table tables[TABLES_PER_APP];
        size_t n = tables_of(fs, adf, tables);

        for (size_t i = 0u; i < n; i++) {
            bool changed = false;

            if (!settle_table(fs, tables[i].node, tables[i].rules, tables[i].count, features->functions, &changed)) {
                return false;
            }
            if (changed) {
                if (*count < cap) {
                    cleared[*count] = tables[i].node;
                }
                (*count)++;
            }
        }
    }
    return true;
}

void urdos_services_note_writer(urdos_service_writers *writers, const urdos_fs *fs, urdos_node ef, uint8_t element, uint16_t identification,
                                bool identified, bool mandated, uint32_t place)
{
    urdos_service_writer *w = NULL;
    bool table = false;
    urdos_node adf;

    if (ef == URDOS_NODE_NONE) {
        return;
    }
    for (adf = urdos_fs_next_adf(fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE && !table; adf = urdos_fs_next_adf(fs, adf)) {
        service_table tables[TABLES_PER_APP];
        size_t n = tables_of(fs, adf, tables);

        for (size_t i = 0u; i < n; i++) {
            table = table || tables[i].node == ef;
        }
    }
    if (!table) {
        return;
    }
    for (uint8_t i = 0u; i < writers->count; i++) {
        if (writers->writer[i].table == ef) {
            w = &writers->writer[i];
        }
    }
    if (w == NULL) {
        if (writers->count >= URDOS_SERVICE_WRITERS) {
            return;
        }
        w = &writers->writer[writers->count++];
    }
    w->table = ef;
    w->element = element;
    w->identification = identification;
    w->identified = identified;
    w->mandated = mandated;
    w->place = place;
}

const urdos_service_writer *urdos_services_writer_of(const urdos_service_writers *writers, urdos_node table)
{
    for (uint8_t i = 0u; i < writers->count; i++) {
        if (writers->writer[i].table == table) {
            return &writers->writer[i];
        }
    }
    return NULL;
}

bool urdos_services_settle(urdos_fs *fs, const urdos_features *features)
{
    size_t count;

    return urdos_services_settle_tables(fs, features, NULL, 0u, &count);
}
