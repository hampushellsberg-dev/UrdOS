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
 * UrdOS: the test configuration state. TS 102 221 v18.4 Annex N (normative) and clause 11.1.1.4.6.11.
 *
 * "A test configuration state shall have only two possible values; active or inactive", it "shall be persistent over
 * the power cycle" and it is per configuration: "In some ecosystems (e.g. GSMA eSIM), a configuration in a UICC is
 * known as a profile" (Annex N.2.1 and its NOTE). So it is an object of the enabled profile's file system, owned by its
 * MF (URDOS_OBJECT_TEST_CONFIG), absent while inactive; the MF's FCP shows it as '8A' (Annex N.2.2).
 *
 * The criterion "is out of the scope of the present document, it is first level application (e.g. NAA) specific"
 * (Annex N.2.1), and Table 11.7a2 defines no criterion type: its three IDs are reserved and RFU, so '8B' is not
 * written (core/src/fcp.c). The criterion of this card is Annex O.1's example, the one network access data that a
 * test configuration of 3GPP has whatever else it carries: every network access application of the profile
 * authenticates with the USIM test algorithm (algorithmID 3, TCA v3.4.1 clause 8.4.2: "usim-test-algorithm"; Table
 * O.1: "Network authentication algorithm XOR"). The means to request the transition is "implementation specific":
 * urdos_test_config_request, for the toolkit side of the test capability (TS 102 241 v18.1 uicc.toolkit.test) and the
 * tests.
 */
#include "admin.h"
#include "urdos/aka.h"

#define STATE_ACTIVE 0x01u

static urdos_object state_object(const urdos_card *card)
{
    urdos_node mf;

    if (!urdos_card_has_files(card)) {
        return URDOS_OBJECT_NONE;
    }
    mf = urdos_fs_mf(card->fs);
    return (mf == URDOS_NODE_NONE) ? URDOS_OBJECT_NONE : urdos_fs_object_find(card->fs, URDOS_OBJECT_TEST_CONFIG, mf);
}

uint8_t urdos_test_config_state(const urdos_card *card)
{
    uint8_t value = 0u;
    urdos_object object = state_object(card);

    /* Table 11.7a1: b1 the state, b8 to b2 "RFU, set to 0". */
    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_read(card->fs, object, &value, 1u)) {
        return 0u;
    }
    return (uint8_t)(value & STATE_ACTIVE);
}

bool urdos_test_config_criterion(const urdos_card *card)
{
    urdos_node adf = URDOS_NODE_NONE;
    unsigned applications = 0u;
    unsigned steps;

    if (!urdos_card_has_files(card)) {
        return false;
    }
    /* "the test configuration criterion shall be fulfilled for all the applications" (Annex N.2.1). */
    for (steps = 0u; steps <= card->fs->node_count; steps++) {
        urdos_aka_binding binding;
        urdos_naa naa;

        adf = urdos_fs_next_adf(card->fs, adf);
        if (adf == URDOS_NODE_NONE) {
            break;
        }
        naa = urdos_naa_of(card->fs, adf);
        if (naa == URDOS_NAA_OTHER) {
            continue;
        }
        applications++;
        if (!urdos_aka_resolve(card->fs, adf, &binding) || binding.info.variant != URDOS_AKA_USIM_TEST) {
            return false;
        }
    }
    /* A profile without a network access application has no NAA data to match. */
    return applications > 0u;
}

static bool write_state(urdos_card *card, uint8_t state)
{
    urdos_object object = state_object(card);
    urdos_object_info info;

    if (object != URDOS_OBJECT_NONE) {
        return urdos_fs_object_write(card->fs, object, 0u, &state, 1u);
    }
    if (state == 0u) {
        return true; /* absent is inactive */
    }
    info.kind = URDOS_OBJECT_TEST_CONFIG;
    info.variant = 0u;
    info.options = 0u;
    info.owner = urdos_fs_mf(card->fs);
    info.size = 1u;
    return urdos_fs_object_create(card->fs, &info, &state) == URDOS_FS_OK;
}

urdos_sw urdos_test_config_request(urdos_card *card)
{
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table N.1: "activate Test configuration state and test config criterion mismatch": inactive, unchanged. */
    if (!urdos_test_config_criterion(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return write_state(card, STATE_ACTIVE) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

bool urdos_test_config_settle(urdos_card *card)
{
    /*
     * Table N.1: "power reset and test configuration criterion mismatch during application initialization" and "update
     * data related to the test configuration criterion ... and mismatches the criterion": inactive. Asked before every
     * command (urdos_admin_gate), so the next command after the change or the reset finds it so; an active state whose
     * criterion holds stays active, and an inactive one becomes active only by the explicit request.
     */
    if (urdos_test_config_state(card) == 0u || urdos_test_config_criterion(card)) {
        return true;
    }
    return write_state(card, 0u);
}
