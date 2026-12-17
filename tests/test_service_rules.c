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
 * UrdOS tests: the services of EF UST the card clears with another (core/src/services.c, tools/uicc_services.py
 * REQUIRES). TS 31.102 v19.5 clause 4.2.44 (page 64): "As the BDN service relies on the Call Control feature,
 * BDN shall only be available if Call Control is available": service 6 goes with service 30.
 */
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/services.h"

/* The first four octets of EF UST after the card settled it on these functions, from `before`. */
static void settled(uint16_t functions, const char *before, const char *after)
{
    static urdos_features features;
    uint8_t want[4];
    uint8_t have[4];

    naa_spec_default();
    naa_spec.ust = before;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    features = naa_features(functions);
    CHECK(urdos_services_settle(&ref_fs, &features));
    CHECK_EQ_U(hex_bytes(after, want, sizeof(want)), sizeof(want));
    CHECK(urdos_fs_read(&ref_fs, naa_tree.ust, 0u, have, sizeof(have)));
    CHECK(memcmp(have, want, sizeof(want)) == 0);
}

/*
 * The ProSe service tables of the USIM (TS 31.102 v19.5 clauses 4.4.8.11 and 4.4.13.2): service 9 of EF PST and
 * service 8 of EF 5G_PROSE_ST, the UICC's usage information reporting, go while the build lacks it; the other services
 * are files, and stay.
 */
static void prose_once(uint16_t functions, const char *pst, const char *prose5g)
{
    static urdos_features features;
    uint8_t want[2];
    uint8_t have[2];

    naa_spec_default();
    naa_spec.options = NAA_IMAGE_PROSE;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    features = naa_features(functions);
    CHECK(urdos_services_settle(&ref_fs, &features));
    CHECK(urdos_fs_read(&ref_fs, naa_tree.pst, 0u, have, 2u));
    CHECK_EQ_U(hex_bytes(pst, want, sizeof(want)), 2u);
    CHECK(memcmp(have, want, 2u) == 0);
    CHECK(urdos_fs_read(&ref_fs, naa_tree.prose5g_st, 0u, have, 2u));
    CHECK_EQ_U(hex_bytes(prose5g, want, sizeof(want)), 2u);
    CHECK(memcmp(have, want, 2u) == 0);
}

static void prose_tables(void)
{
    /* EF PST 'FF 07': services 1 to 11; EF 5G_PROSE_ST 'FF 1F': 1 to 13. */
    prose_once((uint16_t)(URDOS_FUNCTIONS_ALL & ~URDOS_FUNCTION_PROSE_UIR), "FF06", "7F1F");
    prose_once(URDOS_FUNCTIONS_ALL, "FF07", "FF1F");
    if ((URDOS_FUNCTIONS_BUILT & URDOS_FUNCTION_PROSE_UIR) == 0u) {
        prose_once(URDOS_FUNCTIONS_BUILT, "FF06", "7F1F");
    }
    /* A DF ProSe without its EF PST, and an EF that is not a transparent one, are left alone. */
    naa_spec_default();
    naa_spec.options = NAA_IMAGE_PROSE;
    naa_fresh(&urdos_build_features);
    CHECK(urdos_fs_delete(&ref_fs, naa_tree.pst) == URDOS_FS_OK);
    CHECK(urdos_services_settle(&ref_fs, &urdos_build_features));
}

/*
 * Which tables a settling takes a service from, one function at a time: the PEStatus of TCA v3.4.1 clause
 * 8.3.5 is one per such table. Transcribed from tools/data/uicc_services.tsv by class: the functions EF
 * UST, EF IST and the ProSe tables have services waiting for; a code or storage service is never cleared.
 */
static void settle_reports(void)
{
    static const struct {
        uint16_t function;
        bool ust, ist, prose;
    } classes[] = {
        { URDOS_FUNCTION_TOOLKIT, true, true, false },          { URDOS_FUNCTION_USAT_PAIRING, true, false, false },
        { URDOS_FUNCTION_BER_TLV, true, true, false },          { URDOS_FUNCTION_AKA_GBA, true, true, false },
        { URDOS_FUNCTION_AKA_LKE, true, true, false },          { URDOS_FUNCTION_AKA_MBMS, true, false, false },
        { URDOS_FUNCTION_AKA_VGCS, true, false, false },        { URDOS_FUNCTION_AKA_HTTP, false, true, false },
        { URDOS_FUNCTION_BCAST, true, false, false },           { URDOS_FUNCTION_NAI, true, false, false },
        { URDOS_FUNCTION_SUCI_NSWO, true, false, false },       { URDOS_FUNCTION_NETWORK_ID, true, false, false },
        { URDOS_FUNCTION_SMS_PP_DOWNLOAD, true, true, false },  { URDOS_FUNCTION_PROSE_UIR, false, false, true },
        /* UST 29 and 80 out of the toolkit's services: the OTA takes the Cell Broadcast, the BIP agent reads EF NCP-IP. */
        { URDOS_FUNCTION_SMS_CB_DOWNLOAD, true, false, false },
        { URDOS_FUNCTION_NCP_IP, true, false, false },
    };
    static urdos_features features;
    urdos_node cleared[URDOS_SERVICE_WRITERS];
    uint16_t every = 0u;
    size_t count;
    size_t i;

    for (i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        bool ust = false, ist = false, pst = false, prose5g = false;

        every |= classes[i].function;
        naa_spec_default();
        naa_spec.options = NAA_IMAGE_GBA | NAA_IMAGE_PROSE;
        naa_spec.ust = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        naa_spec.ist = "FFFFFF";
        naa_spec.pst = "FF07";
        naa_spec.prose5g_st = "FF1F";
        features = naa_features(URDOS_FUNCTIONS_ALL);
        naa_fresh(&features);
        features = naa_features((uint16_t)((unsigned)URDOS_FUNCTIONS_ALL & ~(unsigned)classes[i].function));
        CHECK(urdos_services_settle_tables(&ref_fs, &features, cleared, URDOS_SERVICE_WRITERS, &count));
        for (size_t j = 0; j < count && j < URDOS_SERVICE_WRITERS; j++) {
            ust = ust || cleared[j] == naa_tree.ust;
            ist = ist || cleared[j] == naa_tree.ist;
            pst = pst || cleared[j] == naa_tree.pst;
            prose5g = prose5g || cleared[j] == naa_tree.prose5g_st;
        }
        CHECK(ust == classes[i].ust && ist == classes[i].ist && pst == classes[i].prose && prose5g == classes[i].prose);
        CHECK_EQ_U(count, (classes[i].ust ? 1u : 0u) + (classes[i].ist ? 1u : 0u) + (classes[i].prose ? 2u : 0u));
        /* Settled once, a table loses nothing more: a second settling reports none. */
        CHECK(urdos_services_settle_tables(&ref_fs, &features, cleared, URDOS_SERVICE_WRITERS, &count));
        CHECK_EQ_U(count, 0u);
    }
    /* The list is whole: every function of features.h is a class above. */
    CHECK_EQ_U(every, URDOS_FUNCTIONS_ALL);
    /* With every function, the code and storage services all stay: no table reported. */
    naa_spec_default();
    naa_spec.ust = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    features = naa_features(URDOS_FUNCTIONS_ALL);
    naa_fresh(&features);
    CHECK(urdos_services_settle_tables(&ref_fs, &features, cleared, URDOS_SERVICE_WRITERS, &count));
    CHECK_EQ_U(count, 0u);
    /* No function: more tables than room in `cleared` are still counted. */
    features = naa_features(0u);
    cleared[1] = (urdos_node)0x4321u;
    CHECK(urdos_services_settle_tables(&ref_fs, &features, cleared, 1u, &count));
    CHECK_EQ_U(count, 2u);
    CHECK(cleared[0] == naa_tree.ust && cleared[1] == (urdos_node)0x4321u);
}

/* The writers kept for the tables: only a service table, the last writer of each, as many as the list holds. */
static void writers(void)
{
    urdos_service_writers w;
    const urdos_service_writer *found;

    naa_spec_default();
    naa_spec.options = NAA_IMAGE_GBA | NAA_IMAGE_PROSE;
    naa_fresh(&urdos_build_features);
    memset(&w, 0, sizeof(w));
    urdos_services_note_writer(&w, &ref_fs, naa_tree.gbabp, 5u, 5u, true, true, 10u);
    urdos_services_note_writer(&w, &ref_fs, URDOS_NODE_NONE, 5u, 5u, true, true, 10u);
    CHECK_EQ_U(w.count, 0u);
    urdos_services_note_writer(&w, &ref_fs, naa_tree.ust, 5u, 5u, true, true, 10u);
    urdos_services_note_writer(&w, &ref_fs, naa_tree.ist, 4u, 9u, true, false, 30u);
    urdos_services_note_writer(&w, &ref_fs, naa_tree.ust, 4u, 9u, true, false, 44u);
    CHECK_EQ_U(w.count, 2u);
    found = urdos_services_writer_of(&w, naa_tree.ust);
    CHECK(found != NULL && found->identification == 9u && !found->mandated && found->place == 44u && found->element == 4u);
    CHECK(urdos_services_writer_of(&w, naa_tree.gbabp) == NULL);
    urdos_services_note_writer(&w, &ref_fs, naa_tree.pst, 4u, 9u, true, false, 50u);
    urdos_services_note_writer(&w, &ref_fs, naa_tree.prose5g_st, 4u, 9u, true, false, 60u);
    CHECK_EQ_U(w.count, 4u);
    w.count = URDOS_SERVICE_WRITERS;
    w.writer[URDOS_SERVICE_WRITERS - 1u].table = URDOS_NODE_NONE;
    urdos_services_note_writer(&w, &ref_fs, naa_tree.prose5g_st, 4u, 9u, true, false, 61u);
    CHECK_EQ_U(w.count, URDOS_SERVICE_WRITERS);
    found = urdos_services_writer_of(&w, naa_tree.prose5g_st);
    CHECK(found != NULL && found->place == 61u);
}

void test_service_rules(void)
{
    settle_reports();
    writers();
    /* Services 6 (byte 1 b6, '20') and 30 (byte 4 b6, '20'); 2 ('02') and 27 (byte 4 b3, '04') are files and code. */
    const uint16_t without_toolkit = (uint16_t)(URDOS_FUNCTIONS_ALL & ~URDOS_FUNCTION_TOOLKIT);

    /* Without the toolkit both go; with it both stay. */
    settled(without_toolkit, "22000024", "02000004");
    settled(URDOS_FUNCTIONS_ALL, "22000024", "22000024");
    /* BDN alone, Call Control not available: BDN is not available either. */
    settled(without_toolkit, "22000004", "02000004");
    /* Call Control alone: it goes, and nothing else does. */
    settled(without_toolkit, "02000024", "02000004");
    /* The build as it is: no toolkit (URDOS_HAS_TOOLKIT 0), so a profile with both comes out with neither. */
    if ((URDOS_FUNCTIONS_BUILT & URDOS_FUNCTION_TOOLKIT) == 0u) {
        settled(URDOS_FUNCTIONS_BUILT, "22000024", "02000004");
    }
    prose_tables();
}
