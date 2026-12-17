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

/* UrdOS tests: the flash model. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flash_model.h"

static uint32_t next(flash_model *m)
{
    m->rng ^= m->rng << 13;
    m->rng ^= m->rng >> 17;
    m->rng ^= m->rng << 5;
    return m->rng;
}

static bool model_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    flash_model *m = (flash_model *)ctx;

    if (m->dead || at > m->api.size || len > m->api.size - at) {
        return false;
    }
    memcpy(out, &m->bytes[at], len);
    return true;
}

static bool model_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    flash_model *m = (flash_model *)ctx;
    size_t i;

    if (m->dead) {
        return false;
    }
    /* A whole page at a page boundary, inside the flash. */
    if (at % m->api.program_unit != 0u || len != m->api.program_unit || at > m->api.size || len > m->api.size - at) {
        m->violation = true;
        return false;
    }
    /* Programmed once between erases, and a program never sets a bit. */
    for (i = 0u; i < len; i++) {
        if (m->bytes[at + i] != 0xFFu || (data[i] & (uint8_t)~m->bytes[at + i]) != 0u) {
            m->violation = true;
            return false;
        }
    }
    m->ops++;
    if (m->refuse_from != 0u && m->ops >= m->refuse_from) {
        return false;
    }
    if (m->cut_at != 0u && m->ops == m->cut_at) {
        for (i = 0u; i < len; i++) {
            uint8_t keep = (m->style == CUT_NOTHING) ? 0xFFu : (m->style == CUT_ALL) ? 0x00u : (uint8_t)next(m);

            /* The bits in `keep` did not get programmed. */
            m->bytes[at + i] = (uint8_t)(data[i] | keep);
        }
        m->cut_kind = data[0];
        m->dead = true;
        return false;
    }
    m->programs++;
    memcpy(&m->bytes[at], data, len);
    if (m->bad_program != 0u && m->programs == m->bad_program) {
        /* A cell that does not take its value: one bit that should be 0 stays 1, in the last byte that has one. */
        for (i = len; i > 0u; i--) {
            if (data[i - 1u] != 0xFFu) {
                uint8_t zero_bits = (uint8_t)~data[i - 1u];

                m->bytes[at + i - 1u] = (uint8_t)(data[i - 1u] | (zero_bits & (uint8_t)(0u - zero_bits)));
                break;
            }
        }
    }
    return true;
}

static bool model_erase(void *ctx, uint32_t at)
{
    flash_model *m = (flash_model *)ctx;
    uint32_t page;
    uint32_t i;

    if (m->dead) {
        return false;
    }
    if (at % m->api.erase_unit != 0u || at >= m->api.size) {
        m->violation = true;
        return false;
    }
    m->ops++;
    if (m->refuse_from != 0u && m->ops >= m->refuse_from) {
        return false;
    }
    if (m->cut_at != 0u && m->ops == m->cut_at) {
        for (page = 0u; page < m->api.erase_unit; page += m->api.program_unit) {
            uint8_t *bytes = &m->bytes[at + page];
            unsigned how = (m->style == CUT_NOTHING) ? 0u : (m->style == CUT_ALL) ? 1u : (next(m) % 4u);

            if (how == 1u) {
                memset(bytes, 0xFF, m->api.program_unit);
            } else if (how == 2u) {
                /* The header as it was, the content half erased. */
                for (i = URDOS_STORE_HEADER; i < m->api.program_unit; i++) {
                    bytes[i] |= (uint8_t)next(m);
                }
                bytes[URDOS_STORE_HEADER] |= (uint8_t)~bytes[URDOS_STORE_HEADER];
            } else if (how == 3u) {
                for (i = 0u; i < m->api.program_unit; i++) {
                    bytes[i] |= (uint8_t)next(m);
                }
            }
        }
        m->cut_kind = -1;
        m->dead = true;
        return false;
    }
    m->erases++;
    m->erase_count[at / m->api.erase_unit]++;
    memset(&m->bytes[at], 0xFF, m->api.erase_unit);
    return true;
}

static void model_working(void *ctx)
{
    ((flash_model *)ctx)->working_calls++;
}

void flash_model_init(flash_model *m, uint32_t size, uint16_t program_unit, uint32_t erase_unit)
{
    /* MAIN-L2: a flash larger than the model's array would be read and written past it. */
    if (size > sizeof(m->bytes)) {
        fprintf(stderr, "flash model: a flash of %lu octets, the model holds %lu (FLASH_MODEL_BYTES)\n", (unsigned long)size,
                (unsigned long)sizeof(m->bytes));
        abort();
    }
    memset(m, 0, sizeof(*m));
    /* What a flash holds before anyone erased it is not blank. */
    memset(m->bytes, 0x3C, sizeof(m->bytes));
    m->api.ctx = m;
    m->api.size = size;
    m->api.program_unit = program_unit;
    m->api.erase_unit = erase_unit;
    m->api.read = model_read;
    m->api.program = model_program;
    m->api.erase = model_erase;
    m->api.working = model_working;
    m->api.cipher = NULL;
    m->rng = 0x2545F491u;
}

void flash_model_power_on(flash_model *m)
{
    m->dead = false;
    m->cut_at = 0u;
    m->refuse_from = 0u;
    m->ops = 0u;
}
