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
 * UrdOS tests: the ARA-M gathers its rules by itself (core/src/ara_install.c, core/src/ara.c,
 * core/src/ara_store.c, core/src/pkg_app.c, core/src/sd_install.c, core/src/sd_delete.c).
 *
 * - (1) The OS ARA-M at 'A00000015141434C00' (GPD_SPE_013 v1.1.0.10 clause 2.1, page 18) on a card whose profile has no
 *   instance of it: SELECT, [Config], GET DATA [All], the refresh tag; STORE DATA sent to it directly '69 82' (4); no
 *   INSTALL [for personalization] reaches it ('6A 88').
 * - (3) An ARA-C of the ISD-A on the platform's file system: its rules answered beside the enabled profile's, in the first
 *   profile and in the second after a change of the enabled profile, the profile's own rules only while it is enabled;
 *   the refresh tag moved by a rule of either.
 * - (5) INSTALL [for install] of the resident load file through the MNO-SD and through the ISD-A, each refusal by its
 *   reason; the instance's rules through INSTALL [for personalization]; its AID taken for every other kind of application.
 * - (6) DELETE: the load file '69 85', an instance with its rules, P2 '80' '6A 80', an instance selected on another channel
 *   '69 85', a domain with an ARA associated '69 85'; the processData of a PE-Application by urdos_ara_process_data, each
 *   refusal by its reason.
 * - A download whose PE-Application makes the profile's ARA-M instance and an ARA-C with a rule each (TCA v3.4.1 clause 8.7.3),
 *   fed as core/src/rsp_session.c feeds it, the power cut at each of its flash operations in three styles on a slice store of
 *   one page and of sixteen: the slot holds nothing (its pages free as before the download) or the profile, whose rules GET
 *   DATA [All] and [Specific] answer once it is enabled. The profile deleted, its pages are free again.
 * - INSTALL [for install] of an ARA-C cut at each flash operation: the instance whole or absent, and made again after.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "support.h"
#include "urdos/ara.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "../core/src/ara_card.h"
#include "../core/src/ara_install.h"
#include "../core/src/internal.h"
#include "../core/src/sd_load.h"
#include "../core/src/sd_metadata.h"
#include "urdos/domain.h"
#include "urdos/mep.h"

void test_ara_resident(void);

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_ARA)
#define LEVEL (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC)
#define MNO 0u
#define SSD 1u

#define ELF_HEX "A00000015141434C"
#define ARA_M_HEX "A00000015141434C00"
#define ARA_C_HEX "A00000015141434C01"
#define ARA_C2_HEX "A00000015141434C02"
#define ISDA_C_HEX "A00000015141434C11"
#define SELECT_ARA_M "00A4040009" ARA_M_HEX
#define CONFIG "80CADF2107E405E603010200"
/* SEAC Table 6-6 rules: AID_X ALWAYS (the profile's), AID_Y NEVER (the ISD-A's), AID_Z ALWAYS (an ARA-C's). */
#define REF_X "E10A4F06A00000015101C100"
#define REF_Y "E10A4F06A00000015102C100"
#define REF_Z "E10A4F06A00000015103C100"
#define RULE_X "E211" REF_X "E303D00101"
#define RULE_Y "E211" REF_Y "E303D00100"
#define RULE_Z "E211" REF_Z "E303D00101"

static const uint8_t ARA_M_AID[] = URDOS_ARA_M_AID;
static const uint8_t ARA_C_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x01u };
static const uint8_t ISDA_C_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x11u };
static const uint8_t ARA_ELF[] = URDOS_ARA_M_ELF_AID;

static uint8_t scratch[URDOS_ARA_SCRATCH];
static urdos_sd_call call;
static uint8_t answer[URDOS_RESPONSE_MAX];
static urdos_response resp;

/* ---- helpers ---- */

/* A command as a terminal sends it under T = 0: '6C XX' again with that Le, '61 XX' with GET RESPONSE. */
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

/* GET DATA [All] after SELECT and [Config]: its status word, the answer in out. */
static unsigned all_rules(void)
{
    if (send(SELECT_ARA_M) != 0x9000u || send(CONFIG) != 0x9000u) {
        return 0u;
    }
    return send("80CAFF4000");
}

static urdos_ara_env env_of(void)
{
    urdos_ara_env env;
    struct urdos_platform *p = test_card_platform();

    memset(&env, 0, sizeof(env));
    env.fs = card.fs;
    env.platform = (p != NULL) ? &p->fs : NULL;
    env.scratch = scratch;
    return env;
}

/* The MNO-SD's (or, `platform`, the ISD-A's) SCP03 session at C-MAC, as tests/test_ara.c's use(). */
static void use(bool platform, uint8_t domain)
{
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = domain;
    call.platform = platform;
    call.key_version = 0x30u;
    call.level = LEVEL;
    call.response_room = URDOS_RESPONSE_MAX;
}

static unsigned sd_command(urdos_sd_handler *handler, uint8_t ins, uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t data[300];
    size_t len = hex_bytes(hex, data, sizeof(data));
    urdos_command cmd;
    unsigned sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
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

/* INSTALL [for install] (P1 '04') or [for install and make selectable] ('0C'): GPCS v2.4 Table 11-43, the token empty. */
static unsigned install(uint8_t p1, const char *elf, const char *module, const char *aid, const char *privileges, const char *params)
{
    char data[400];
    size_t e = strlen(elf) / 2u;
    size_t m = strlen(module) / 2u;
    size_t a = strlen(aid) / 2u;
    size_t p = strlen(privileges) / 2u;
    size_t q = strlen(params) / 2u;

    (void)snprintf(data, sizeof(data), "%02X%s%02X%s%02X%s%02X%s%02X%s00", (unsigned)e, elf, (unsigned)m, module, (unsigned)a, aid, (unsigned)p,
                   privileges, (unsigned)q, params);
    return sd_command(urdos_sd_install, 0xE6u, p1, 0x00u, data);
}

/* The same INSTALL in a transaction whose commit may be cut (no check on it): for the power cut loop. */
static void install_cut(const char *aid)
{
    char hex[120];
    uint8_t data[60];
    size_t len;
    urdos_command cmd;
    urdos_tx *tx = urdos_card_tx(&card);

    (void)snprintf(hex, sizeof(hex), "08" ELF_HEX "09" ARA_M_HEX "%02X%s" "0100" "02C900" "00", (unsigned)(strlen(aid) / 2u), aid);
    len = hex_bytes(hex, data, sizeof(data));
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE6u;
    cmd.p1 = 0x0Cu;
    cmd.has_p3 = true;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    if (urdos_tx_begin(tx)) {
        if (urdos_sd_install(&card, &call, &cmd, &resp) == URDOS_SW_OK) {
            (void)urdos_tx_commit(tx);
        } else {
            urdos_tx_abort(tx);
        }
    }
}

/* INSTALL [for personalization] (Table 11-47), then one STORE DATA of Command-Store-REF-AR-DO with `rule`. */
static unsigned perso_store(const char *aid, const char *rule)
{
    char data[400];
    unsigned sw;

    (void)snprintf(data, sizeof(data), "0000%02X%s000000", (unsigned)(strlen(aid) / 2u), aid);
    sw = sd_command(urdos_sd_install, 0xE6u, 0x20u, 0x00u, data);
    if (sw != 0x9000u) {
        return sw;
    }
    (void)snprintf(data, sizeof(data), "F0%02X%s", (unsigned)(strlen(rule) / 2u), rule);
    return sd_command(urdos_sd_store_data, 0xE2u, 0x90u, 0x00u, data);
}

static unsigned delete_aid(uint8_t p2, const char *aid)
{
    char data[80];

    (void)snprintf(data, sizeof(data), "4F%02X%s", (unsigned)(strlen(aid) / 2u), aid);
    return sd_command(urdos_sd_delete, 0xE4u, 0x00u, p2, data);
}

/* The ISD-A's record (the unit image has none), as tests/test_casd.c makes it: Authorized Management, PERSONALIZED. */
static void isd_a_made(void)
{
    static const uint8_t aid[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
    urdos_sd isd_a;

    if (card.platform == NULL || urdos_sd_read(&card.platform->fs, URDOS_ISD_A_INDEX, &isd_a)) {
        return;
    }
    memset(&isd_a, 0, sizeof(isd_a));
    isd_a.aid_len = sizeof(aid);
    memcpy(isd_a.aid, aid, sizeof(aid));
    isd_a.privileges[0] = 0x80u;
    isd_a.privileges[1] = 0xC0u;
    isd_a.life_cycle = URDOS_SD_PERSONALIZED;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(&card.platform->fs, URDOS_ISD_A_INDEX, &isd_a), URDOS_FS_OK);
    test_work_ends();
}

/* ---- (1) and (4): the OS ARA-M without an instance ---- */

static void test_os_ara_m(void)
{
    uint8_t tag[8];
    urdos_ara a;

    fresh_with(IMAGE);
    CHECK(!urdos_ara_read(card.fs, URDOS_ARA_M, &a));
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK(data_is("6F0B8409" ARA_M_HEX));
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ARA);
    CHECK_EQ_U(send(CONFIG), 0x9000u);
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK(data_is("FF4000"));
    /* Table 4-3 as tests/test_ara.c holds it: no rule for the target, '6A 88'. */
    CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015101C100"), 0x6A88u);
    /* Table 4-4: the refresh tag, the same while the set does not change. */
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(out_len == 13u && out[0] == 0xDFu && out[1] == 0x20u && out[2] == 0x08u);
    memcpy(tag, &out[3], 8u);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(out_len == 13u && memcmp(tag, &out[3], 8u) == 0);
    /* STORE DATA on the device's channel stays '69 82'. */
    CHECK_EQ_U(send("80E2900015F013" RULE_X), 0x6982u);
    /* An ARA-C AID nobody installed is the file system's to answer, and refused: the ARA-M stays selected. */
    CHECK(send("00A4040009" ARA_C_HEX) != 0x9000u && card.sel.application == URDOS_APPLICATION_ARA && card.sel.domain == URDOS_ARA_M);
    /* No profile instance: INSTALL [for personalization] of the module's AID reaches no ARA ('6A 88'). */
    use(false, MNO);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x6A88u);
    /* An instance made by INSTALL: its rule moves the refresh tag; GET DATA [All] answers it. */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_X));
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(out_len == 13u && memcmp(tag, &out[3], 8u) != 0);
    printf("ara resident: the OS ARA-M without an instance (SELECT, [Config], [All], [Specific], the refresh tag, '69 82', '6A 88')\n");
}

/* ---- (5): INSTALL [for install] through the MNO-SD, each refusal by its reason ---- */

static void test_install(void)
{
    urdos_ara_env env;
    urdos_ara a;
    uint8_t index = 0u;

    fresh_with(IMAGE);
    use(false, MNO);
    /* CIC v2.1 clause 5.8.4.2: a module that is not the ARA's, '6A 88'. */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_C_HEX, ARA_C_HEX, "00", "C900"), 0x6A88u);
    /* CIC v2.1 clause 5.8.4.4: the Security Domain privilege '69 85'; Card Reset, an RFU bit '6A 80'. */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "80", "C900"), 0x6985u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "04", "C900"), 0x6A80u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "000001", "C900"), 0x6A80u);
    /* The ARA's places for parameters: none for 'EA', 'CA' or 'CF' ('6A 80'). */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900EA03800100"), 0x6A80u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900EF03CF0101"), 0x6A80u);
    /* The AID of the MNO-SD, '69 85' (CIC v2.1 clause 5.8.4.3). */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, "A000000151000000", "00", "C900"), 0x6985u);
    env = env_of();
    CHECK(!urdos_ara_locate(&env, ARA_C_AID, sizeof(ARA_C_AID), &index));
    /* The ARA-M instance and an ARA-C, SELECTABLE; the ARA-M instance a second time '69 85' (page 19). */
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x6985u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900C80200FF"), 0x9000u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x6985u);
    CHECK(urdos_ara_read(card.fs, URDOS_ARA_M, &a) && a.kind == URDOS_ARA_KIND_M && a.sd == MNO && a.life_cycle == URDOS_ARA_SELECTABLE);
    CHECK(urdos_ara_find(card.fs, ARA_C_AID, sizeof(ARA_C_AID), &index) && index == 1u);
    CHECK(urdos_ara_read(card.fs, index, &a) && a.kind == URDOS_ARA_KIND_C && a.registered && a.pages == URDOS_ARA_PAGES_DEFAULT);
    /* INSTALL [for install] alone: INSTALLED, not selectable ('6A 82', SEAC clause 4 page 31). */
    CHECK_EQ_U(install(0x04u, ELF_HEX, ARA_M_HEX, ARA_C2_HEX, "000000", "C900"), 0x9000u);
    CHECK_EQ_U(send("00A4040009" ARA_C2_HEX), 0x6A82u);
    CHECK_EQ_U(send("00A4040009" ARA_C_HEX), 0x9000u);
    /* INSTALL [for make selectable] (Table 11-45): no Card Reset ('6A 80'); SELECTABLE once ('69 85' after). */
    CHECK_EQ_U(sd_command(urdos_sd_install, 0xE6u, 0x08u, 0x00u, "0000" "09" ARA_C2_HEX "0104" "00" "00"), 0x6A80u);
    CHECK_EQ_U(sd_command(urdos_sd_install, 0xE6u, 0x08u, 0x00u, "0000" "09" ARA_C2_HEX "0100" "00" "00"), 0x9000u);
    CHECK_EQ_U(sd_command(urdos_sd_install, 0xE6u, 0x08u, 0x00u, "0000" "09" ARA_C2_HEX "0100" "00" "00"), 0x6985u);
    CHECK_EQ_U(sd_command(urdos_sd_install, 0xE6u, 0x08u, 0x00u, "0000" "09" "A00000015141434C0F" "0100" "00" "00"), 0x6A88u);
    CHECK_EQ_U(send("00A4040009" ARA_C2_HEX), 0x9000u);
    /* The ARA's AIDs are no other application's (core/src/domain.c, core/src/sd_install.c): load file, module, an ARA-C's. */
    CHECK(urdos_domain_aid_reserved(ARA_ELF, sizeof(ARA_ELF)) && urdos_domain_aid_reserved(ARA_M_AID, sizeof(ARA_M_AID)));
    CHECK(!urdos_domain_aid_reserved(ARA_C_AID, sizeof(ARA_C_AID)));
    CHECK(urdos_sd_aid_taken(&card, 0u, false, ARA_C_AID, sizeof(ARA_C_AID)));
    CHECK(urdos_sd_aid_taken(&card, 0u, false, ARA_M_AID, sizeof(ARA_M_AID)));
    {
        static const uint8_t none[3] = { 0u, 0u, 0u };

        test_work_begins();
        CHECK_EQ_U(urdos_sd_install_instance_checks(&card, card.fs, 0u, ARA_C_AID, sizeof(ARA_C_AID), none, true, NULL, 0u, NULL, 0u, false, 0u),
                   URDOS_SW_CONDITIONS_NOT_SATISFIED);
        test_work_ends();
    }
    /* INSTALL [for load] of the resident load file: its AID is taken (core/src/sd_load.c, CIC v2.1 clause 5.8.3.1 '6985'). */
    CHECK(urdos_sd_aid_taken(&card, 0u, false, ARA_ELF, sizeof(ARA_ELF)) && urdos_sd_aid_taken(&card, 0u, true, ARA_ELF, sizeof(ARA_ELF)));
    /* The rules: the ARA-M instance's and the ARA-C's through INSTALL [for personalization], answered together. */
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_C_HEX, RULE_Z), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Z));
    /* Clause 2.2: the second ARA-C's rule beside them: two ARA-Cs in one GET DATA [All], in the order of their places. */
    CHECK_EQ_U(perso_store(ARA_C2_HEX, RULE_Y), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4039" RULE_X RULE_Z RULE_Y));
    printf("ara resident: INSTALL [for install] of the resident ARA through the MNO-SD, 9 refusals by their reasons, made selectable, two ARA-Cs in one [All], personalised\n");
}

/* ---- (3) and (5): the ISD-A's ARA-C beside the profile's, through a change of the enabled profile ---- */

/* The enabled profile's slot: the image's (0) after fresh_on; switch_to keeps it. */
static uint16_t enabled_slot;

static bool switch_to(uint16_t slot)
{
    struct urdos_platform *p = test_card_platform();
    bool ok;

    test_work_begins();
    ok = p != NULL && urdos_platform_switch(p, enabled_slot, slot) == URDOS_PLATFORM_OK;
    test_work_ends();
    if (ok) {
        enabled_slot = slot;
    }
    return ok && power_cycle();
}

static void test_isd_a(void)
{
    uint8_t tag[8];
    uint8_t index = 0u;
    urdos_ara_env env;

    test_platform_objects = 40u;
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    test_platform_objects = 0u;
    enabled_slot = 0u;
    isd_a_made();
    /* The ISD-A installs an ARA-C on the platform's file system; no ARA-M instance of it ('69 85'). */
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x6985u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ISDA_C_HEX, "00", "C900"), 0x9000u);
    env = env_of();
    CHECK(urdos_ara_locate(&env, ISDA_C_AID, sizeof(ISDA_C_AID), &index) && index == (URDOS_ARA_ON_PLATFORM | 1u));
    CHECK(!urdos_ara_find(card.fs, ISDA_C_AID, sizeof(ISDA_C_AID), &index));
    CHECK_EQ_U(perso_store(ISDA_C_HEX, RULE_Y), 0x9000u);
    /* The profile's MNO-SD cannot reach it, nor take its AID (one name space). */
    use(false, MNO);
    CHECK_EQ_U(perso_store(ISDA_C_HEX, RULE_X), 0x6A88u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ISDA_C_HEX, "00", "C900"), 0x6985u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x9000u);
    /* Page 55's '6A 89': a REF-DO the ISD-A's ARA-C has, refused to the profile's ARA-M instance. */
    CHECK_EQ_U(perso_store(ARA_M_HEX, "E211" REF_Y "E303D00101"), 0x6A89u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Y));
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    memcpy(tag, &out[3], 8u);
    /* The ISD-A's ARA-C is selectable by its AID; the OS ARA-M is reached with the profile's instance there. */
    CHECK_EQ_U(send("00A4040009" ISDA_C_HEX), 0x9000u);
    CHECK_EQ_U(card.sel.domain, URDOS_ARA_ON_PLATFORM | 1u);
    /* The second profile enabled: the ISD-A's rule, not the first profile's (the enabled profile's). */
    CHECK(switch_to(TEST_SLOT_SECOND));
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_Y));
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(memcmp(tag, &out[3], 8u) != 0);
    memcpy(tag, &out[3], 8u);
    /* A rule given to the ISD-A's ARA-C there: the refresh tag moves (the set's digest). */
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(perso_store(ISDA_C_HEX, RULE_Z), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_Y RULE_Z));
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(memcmp(tag, &out[3], 8u) != 0);
    /* The first profile again: both sets. */
    CHECK(switch_to(0u));
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4039" RULE_X RULE_Y RULE_Z));
    /* (6): the ISD-A deletes its ARA-C, its rules with it. */
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(delete_aid(0x00u, ISDA_C_HEX), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_X));
    /* (6): the first profile deleted (from the second): its ARA-M instance and rules go with its file system. */
    CHECK(switch_to(TEST_SLOT_SECOND));
    {
        struct urdos_platform *p = test_card_platform();

        test_work_begins();
        CHECK(p != NULL && urdos_platform_profile_drop(p, 0u) == URDOS_PLATFORM_OK);
        test_work_ends();
    }
    CHECK(power_cycle());
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4000"));
    {
        uint8_t state = 0u;
        uint16_t room = 0u;

        CHECK(!urdos_platform_profile_info(test_card_platform(), 0u, &state, &room));
    }
    printf("ara resident: an ARA-C of the ISD-A answered with each enabled profile's rules, through two changes of profile and a deletion\n");
}

/* ---- (6): DELETE ---- */

static void test_delete(void)
{
    urdos_ara_env env;
    urdos_ara_spec spec;
    uint8_t index = 0u;

    fresh_with(IMAGE);
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_C_HEX, RULE_Z), 0x9000u);
    /* CIC v2.1 page 41: the resident load file, "still being referenced on the card", is not deleted ('69 85'), with P2 '80' neither. */
    CHECK_EQ_U(delete_aid(0x00u, ELF_HEX), 0x6985u);
    CHECK_EQ_U(delete_aid(0x80u, ELF_HEX), 0x6985u);
    /* P2 '80' names a load file: an instance's AID '6A 80'. */
    CHECK_EQ_U(delete_aid(0x80u, ARA_C_HEX), 0x6A80u);
    /* Selected on channel 1: '69 85' (GPCS v2.4 page 128). */
    CHECK_EQ_U(send("0070000001"), 0x9000u);
    CHECK_EQ_U(run_on(1u, "00A4040009" ARA_C_HEX) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(send("00A4040008A000000151000000") & 0xFF00u, 0x9000u);
    CHECK_EQ_U(delete_aid(0x00u, ARA_C_HEX), 0x6985u);
    CHECK_EQ_U(send("0070800100"), 0x9000u);
    CHECK_EQ_U(delete_aid(0x00u, ARA_C_HEX), 0x9000u);
    CHECK(!urdos_ara_find(card.fs, ARA_C_AID, sizeof(ARA_C_AID), &index));
    CHECK_EQ_U(delete_aid(0x00u, ARA_C_HEX), 0x6A88u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4000"));
    /* The profile's ARA-M instance deleted: the OS ARA-M answers on. */
    CHECK_EQ_U(delete_aid(0x00u, ARA_M_HEX), 0x9000u);
    CHECK_EQ_U(delete_aid(0x00u, ARA_M_HEX), 0x6A88u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4000"));
    /* A domain an ARA is associated with is not deleted (GPCS v2.4 clause 9.5.1); without it the ARA is not the reason. */
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_ARA_KIND_C;
    spec.aid_len = sizeof(ARA_C_AID);
    memcpy(spec.aid, ARA_C_AID, sizeof(ARA_C_AID));
    spec.sd = SSD;
    spec.life_cycle = URDOS_ARA_SELECTABLE;
    env = env_of();
    test_work_begins();
    CHECK_EQ_U(urdos_ara_create(&env, &spec, &index), URDOS_SW_OK);
    test_work_ends();
    {
        urdos_sd ssd;
        char hex[40];
        unsigned i;

        CHECK(urdos_sd_read(card.fs, SSD, &ssd));
        for (i = 0u; i < ssd.aid_len && i < 16u; i++) {
            (void)snprintf(&hex[2u * i], 3u, "%02X", ssd.aid[i]);
        }
        CHECK_EQ_U(delete_aid(0x00u, hex), 0x6985u);
        CHECK_EQ_U(delete_aid(0x00u, ARA_C_HEX), 0x9000u);
        CHECK_EQ_U(delete_aid(0x00u, hex), 0x9000u);
    }
    printf("ara resident: DELETE of the resident load file, of instances (selected elsewhere, P2 '80'), of a domain an ARA is associated with\n");
}

/* ---- processData: one STORE DATA of Table 5-1 each, refused by its reason ---- */

static void test_process_data(void)
{
    static const struct {
        const char *command;
        unsigned sw;
    } ROWS[] = {
        { "80E2900015F013" RULE_X, 0x9000u },
        /* An Le after it is read over; the class's channel bits too; the length '81'. */
        { "81E2900015F013" RULE_Z "00", 0x9000u },
        { "80E2900016F08113" RULE_Y, 0x9000u },
        { "84E2900015F013" RULE_X, 0x6E00u },
        { "00E2900015F013" RULE_X, 0x6E00u },
        { "80CA900015F013" RULE_X, 0x6D00u },
        { "80E2900000", 0x6700u },
        { "80E2900016F013" RULE_X, 0x6700u },
        { "80E2", 0x6700u },
        { "80E2880015F013" RULE_X, 0x6A86u },
        { "80E2910015F013" RULE_X, 0x6A86u },
        { "80E2100015F013" RULE_X, 0x6A86u },
        { "80E2920015F013" RULE_X, 0x6A86u },
        { "80E2900015F113" RULE_X, 0x6A80u },
        { "80E2900015E713" RULE_X, 0x6A80u },
        { "80E2900001F0", 0x6A80u },
        { "80E2900005F083000001", 0x6A80u },
        { "80E2900005F0820201E2", 0x6A84u },
        { "80E2900006F010E2010000", 0x6A80u },
        { "80E2900005F003E10100", 0x6A80u },
        /* What urdos_ara_store_rule refuses: a REF-AR-DO around nothing it reads (page 55, '6A 80'). */
        { "80E2900005F003E20100", 0x6A80u },
    };
    urdos_ara_env env;
    uint8_t command[300];
    size_t i;
    size_t n;

    fresh_with(IMAGE);
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    env = env_of();
    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        n = hex_bytes(ROWS[i].command, command, sizeof(command));
        test_work_begins();
        CHECK_EQ_U(urdos_ara_process_data(&env, URDOS_ARA_M, command, n), ROWS[i].sw);
        test_work_ends();
    }
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4039" RULE_X RULE_Z RULE_Y));
    /* urdos_ara_instance_make's own refusals: no module, an AID of 4 octets, a life cycle state of none of the four. */
    {
        urdos_ara_instance_spec spec;
        uint8_t index = 0u;

        memset(&spec, 0, sizeof(spec));
        spec.module = ARA_M_AID;
        spec.module_len = sizeof(ARA_M_AID);
        spec.aid = ARA_C_AID;
        spec.aid_len = 4u;
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        test_work_begins();
        CHECK_EQ_U(urdos_ara_instance_make(&env, &spec, &index), URDOS_SW_INCORRECT_DATA);
        spec.aid_len = sizeof(ARA_C_AID);
        spec.life_cycle = 0x0Fu;
        CHECK_EQ_U(urdos_ara_instance_make(&env, &spec, &index), URDOS_SW_INCORRECT_DATA);
        spec.life_cycle = URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT;
        spec.module = NULL;
        CHECK_EQ_U(urdos_ara_instance_make(&env, &spec, &index), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        spec.module = ARA_M_AID;
        CHECK_EQ_U(urdos_ara_instance_make(&env, &spec, &index), URDOS_SW_OK);
        test_work_ends();
        /* LOCKED: not selectable, its rules left out. */
        CHECK_EQ_U(send("00A4040009" ARA_C_HEX), 0x6A82u);
    }
    CHECK(urdos_ara_is_load_file(ARA_ELF, sizeof(ARA_ELF)) && !urdos_ara_is_load_file(ARA_M_AID, sizeof(ARA_M_AID)));
    CHECK(urdos_ara_is_module(ARA_M_AID, sizeof(ARA_M_AID)) && !urdos_ara_is_module(ARA_ELF, sizeof(ARA_ELF)) && !urdos_ara_is_module(NULL, 9u));
    printf("ara resident: %u processData strings, each refusal by its reason\n", (unsigned)(sizeof(ROWS) / sizeof(ROWS[0])));
}

/* ---- INSTALL [for install] cut at each flash operation ---- */

static uint8_t saved[sizeof(card_flash.bytes)];

/* 0: no ARA-C (and none in the way of a new one), 1: the ARA-C whole and selectable, 2: anything else. */
static unsigned installed_state(void)
{
    urdos_ara a;
    uint8_t index = 0u;
    bool found = urdos_ara_find(card.fs, ARA_C_AID, sizeof(ARA_C_AID), &index);

    if (!found) {
        return send("00A4040009" ARA_C_HEX) != 0x9000u ? 0u : 2u;
    }
    return (urdos_ara_read(card.fs, index, &a) && a.kind == URDOS_ARA_KIND_C && send("00A4040009" ARA_C_HEX) == 0x9000u) ? 1u : 2u;
}

static void test_install_cut(test_backing backing)
{
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned long total;
    unsigned long k;
    unsigned s;
    unsigned bad = 0u;

    fresh_on(backing, IMAGE);
    CHECK(power_cycle());
    memcpy(saved, card_flash.bytes, sizeof(saved));
    use(false, MNO);
    total = card_flash.ops;
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
    total = card_flash.ops - total;
    CHECK(power_cycle() && installed_state() == 1u);
    for (k = 1u; k <= total; k++) {
        for (s = 0u; s < 3u; s++) {
            unsigned got;

            memcpy(card_flash.bytes, saved, sizeof(saved));
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            card_flash.cut_at = card_flash.ops + k;
            card_flash.style = styles[s];
            install_cut(ARA_C_HEX);
            card_flash.cut_at = 0u;
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            got = installed_state();
            seen[got]++;
            CHECK(got != 2u);
            if (got == 2u && ++bad >= 8u) {
                return;
            }
            /* Nothing left in the way: the instance is made again, whole. */
            if (got == 0u && (k % 16u == 0u || k + 4u > total)) {
                CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
                CHECK(installed_state() == 1u);
            }
        }
    }
    printf("ara resident, %s: INSTALL [for install] of an ARA-C cut at each of %lu flash operations in 3 styles: %u times none, %u times whole, "
           "%u otherwise\n", test_backing_name(backing), total, seen[0], seen[1], seen[2]);
}

/* ---- a download whose PE-Application instantiates the resident ARA ---- */

#define BEFORE PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_GFM PKG_SMALL_USIM PKG_SMALL_PIN_USIM PKG_SMALL_AKA
#define KEY_DATA "C3 A5 5A 3C 96 69 0F F0 12 34 56 78 9A BC DE F0"
#define AES(id) "30{ 95 01 18 82 01 " id " 83 01 02 30{ 30{ 80 01 88 86{ " KEY_DATA " } } } } "
#define SD_ELEMENT                                                                                                          \
    "A6{ A0{ 80 00 81 01 09 } A1{ 4F 07 A0 00 00 01 51 53 50 4F 08 A0 00 00 01 51 53 50 41 4F 08 A0 00 00 01 51 00 00 00 " \
    "82 03 82 DC 00 83 01 0F C9 0D 81 02 80 00 82 01 F0 83 01 F0 87 01 F0 } A2{ " AES("01") AES("02") "} } "
/*
 * The PE-Application (TCA v3.4.1 clause 8.7, AUTOMATIC TAGS): no loadBlock; instanceList [2] with the ARA-M instance and
 * an ARA-C, each with one processData string: STORE DATA of Command-Store-REF-AR-DO (SEAC Table 5-1).
 */
#define APP_ELEMENT                                                                                                     \
    "A8{ A0{ 80 00 81 01 0A } A2{ "                                                                                     \
    "30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 00 4F 09 A0 00 00 01 51 41 43 4C 00 82 03 00 00 00 " \
    "C9 00 30{ 04 1A 80 E2 90 00 15 F0 13 E2 11 E1 0A 4F 06 A0 00 00 01 51 01 C1 00 E3 03 D0 01 01 } } "               \
    "30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 00 4F 09 A0 00 00 01 51 41 43 4C 01 82 03 00 00 00 " \
    "C9 00 30{ 04 1A 80 E2 90 00 15 F0 13 E2 11 E1 0A 4F 06 A0 00 00 01 51 03 C1 00 E3 03 D0 01 01 } } } } "

static char text[8000];
static uint8_t package[4000];
static size_t package_len;
static size_t app_at;
static size_t end_at;

static bool package_made(const char *app)
{
    uint8_t probe[64];
    size_t head;
    size_t tail;
    int n;

    n = snprintf(text, sizeof(text), "%s%s", BEFORE, SD_ELEMENT);
    head = pkg_text(text, package, sizeof(package));
    n += snprintf(&text[n], sizeof(text) - (size_t)n, "%s%s", app, PKG_SMALL_END);
    tail = pkg_text(PKG_SMALL_END, probe, sizeof(probe));
    if (n <= 0 || (size_t)n >= sizeof(text) - 1u || head == 0u || tail == 0u) {
        return false;
    }
    package_len = pkg_text(text, package, sizeof(package));
    app_at = head;
    end_at = package_len - tail;
    return package_len > end_at && end_at > app_at;
}

static urdos_install installing;
static urdos_profile profile;
#define PROFILE_ROOM 63u
static uint16_t profile_table[PROFILE_ROOM];
static urdos_fs profile_fs;

static uint16_t free_slot(void)
{
    struct urdos_platform *p = test_card_platform();
    uint8_t state = 0u;
    uint16_t room = 0u;
    uint16_t slot;

    for (slot = 0u; p != NULL && slot < p->shape.slots; slot++) {
        if (!urdos_platform_profile_info(p, slot, &state, &room)) {
            return slot;
        }
    }
    return 0xFFFFu;
}

/* As tests/test_pkg_app_cuts.c's download(): the profile made, three pieces of a transaction each, the last DISABLED. */
static bool download(uint16_t slot)
{
    struct urdos_platform *p = test_card_platform();
    urdos_tx *tx = urdos_card_tx(&card);
    const size_t cuts[4] = { 0u, app_at, end_at, package_len };
    unsigned piece;
    bool ok = true;

    if (p == NULL || !urdos_tx_begin(tx)) {
        return false;
    }
    memset(&profile, 0, sizeof(profile));
    if (urdos_platform_profile_create(p, slot, PROFILE_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(p, slot, &profile, profile_table, PROFILE_ROOM) != URDOS_PLATFORM_OK ||
        urdos_fs_format(&profile_fs, &profile.slice.storage, 96u, 24u, 32u) != URDOS_FS_OK) {
        urdos_tx_abort(tx);
        return false;
    }
    if (!urdos_tx_commit(tx)) {
        return false;
    }
    urdos_platform_profile_bind(&profile, &profile_fs);
    urdos_install_begin_in_place(&installing, &profile_fs);
    installing.platform_fs = &p->fs;
    urdos_sd_load_install_apps(&card, &installing, slot);
    installing.ara_scratch = scratch;
    for (piece = 0u; piece < 3u && ok; piece++) {
        if (!urdos_tx_begin(tx)) {
            ok = false;
            break;
        }
        ok = urdos_install_feed(&installing, &package[cuts[piece]], cuts[piece + 1u] - cuts[piece]);
        if (ok && piece == 2u) {
            ok = urdos_install_finish(&installing) && urdos_platform_profile_set_state(p, slot, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK;
        }
        ok = urdos_tx_commit(tx) && ok;
    }
    urdos_platform_profile_close(&profile);
    return ok;
}

/* 0: no profile in the slot, 1: the profile DISABLED, 2: anything else. */
static unsigned slot_state(uint16_t slot)
{
    struct urdos_platform *p = test_card_platform();
    uint8_t state = 0u;
    uint16_t room = 0u;

    if (p == NULL) {
        return 2u;
    }
    if (!urdos_platform_profile_info(p, slot, &state, &room)) {
        return 0u;
    }
    return state == (uint8_t)URDOS_PROFILE_DISABLED ? 1u : 2u;
}

/* The slot's profile enabled, the card started again: both rules from the OS ARA-M, [All] and [Specific]; then back. */
static bool slot_rules(uint16_t slot)
{
    bool ok;

    if (!switch_to(slot)) {
        return false;
    }
    ok = all_rules() == 0x9000u && data_is("FF4026" RULE_X RULE_Z);
    ok = send("80CAFF500C" REF_Z "00") == 0x9000u && data_is("FF5005E303D00101") && ok;
    ok = send("80CAFF500C" REF_Y "00") == 0x6A88u && ok;
    return switch_to(0u) && ok;
}

static void test_download_cut(test_backing backing)
{
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    struct urdos_platform *p;
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned long total;
    unsigned long k;
    unsigned bad = 0u;
    uint16_t slot;
    uint16_t free_before;
    unsigned s;

    if (!package_made(APP_ELEMENT)) {
        CHECK(false);
        return;
    }
    fresh_on(backing, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    enabled_slot = 0u;
    p = test_card_platform();
    if (p == NULL) {
        CHECK(false);
        return;
    }
    test_work_begins();
    CHECK(urdos_platform_profile_drop(p, TEST_SLOT_SECOND) == URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle());
    slot = free_slot();
    CHECK(slot != 0xFFFFu);
    if (slot == 0xFFFFu) {
        return;
    }
    free_before = urdos_platform_free_pages(test_card_platform());
    memcpy(saved, card_flash.bytes, sizeof(saved));
    /* The reference: installed; the enabled profile's GET DATA without the new profile's rules; with them once it is enabled. */
    CHECK(download(slot));
    {
        const urdos_install_report *report = urdos_install_result(&installing);

        CHECK(report->installed);
        if (!report->installed && report->count > 0u) {
            printf("  ara resident: the download was refused, status %u of element %u\n", (unsigned)report->status[report->count - 1u].status,
                   (unsigned)report->status[report->count - 1u].identification);
        }
    }
    CHECK(power_cycle() && slot_state(slot) == 1u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4000"));
    CHECK(slot_rules(slot));
    /* (6): the profile deleted takes its instances and rules with it: its pages free again. */
    test_work_begins();
    CHECK(urdos_platform_profile_drop(test_card_platform(), slot) == URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle() && slot_state(slot) == 0u && urdos_platform_free_pages(test_card_platform()) == free_before);
    /* The cuts. */
    memcpy(card_flash.bytes, saved, sizeof(saved));
    CHECK(power_cycle());
    total = card_flash.ops;
    CHECK(download(slot));
    total = card_flash.ops - total;
    for (k = 1u; k <= total; k++) {
        for (s = 0u; s < 3u; s++) {
            unsigned got;

            memcpy(card_flash.bytes, saved, sizeof(saved));
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            card_flash.cut_at = card_flash.ops + k;
            card_flash.style = styles[s];
            (void)download(slot);
            card_flash.cut_at = 0u;
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            got = slot_state(slot);
            if (got == 0u && urdos_platform_free_pages(test_card_platform()) != free_before) {
                got = 2u;
            }
            seen[got]++;
            CHECK(got != 2u);
            if (got == 2u) {
                printf("  ara resident, %s: after a cut at operation %lu (style %u) the slot holds %u\n", test_backing_name(backing), k, s, got);
                if (++bad >= 8u) {
                    return;
                }
            }
            /* Every 8th whole profile, and each of the last four, answers its rules once enabled. */
            if (got == 1u && (seen[1] % 8u == 1u || k + 4u > total)) {
                CHECK(slot_rules(slot));
            }
        }
    }
    printf("ara resident, %s: a download whose PE-Application makes the ARA-M instance and an ARA-C with a rule each, cut at each of %lu "
           "flash operations in 3 styles: %u times nothing, %u times all of it, %u otherwise\n",
           test_backing_name(backing), total, seen[0], seen[1], seen[2]);
}

/* A download refused by the card's interpreter: the element's status, nothing left in the slot. */
/* An ARA-C of the ISD-A, 'A00000015141434C05', made before the next refused_download (the platform's name space). */
static bool isda_c_first;

static void refused_download(const char *app, uint16_t status)
{
    uint16_t slot;
    uint16_t free_before;
    const urdos_install_report *report;

    if (!package_made(app)) {
        CHECK(false);
        return;
    }
    test_platform_objects = isda_c_first ? 40u : 0u;
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    test_platform_objects = 0u;
    test_work_begins();
    CHECK(urdos_platform_profile_drop(test_card_platform(), TEST_SLOT_SECOND) == URDOS_PLATFORM_OK);
    test_work_ends();
    if (isda_c_first) {
        urdos_ara_spec spec;
        urdos_ara_env env = env_of();
        uint8_t made = 0u;

        isd_a_made();
        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_ARA_KIND_C;
        spec.aid_len = sizeof(ARA_C_AID);
        memcpy(spec.aid, ARA_C_AID, sizeof(ARA_C_AID));
        spec.aid[spec.aid_len - 1u] = 0x05u;
        spec.sd = URDOS_ISD_A_INDEX;
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        spec.platform = true;
        test_work_begins();
        CHECK_EQ_U(urdos_ara_create(&env, &spec, &made), URDOS_SW_OK);
        test_work_ends();
    }
    CHECK(power_cycle());
    slot = free_slot();
    free_before = urdos_platform_free_pages(test_card_platform());
    CHECK(!download(slot));
    report = urdos_install_result(&installing);
    CHECK(!report->installed && report->count > 0u);
    if (report->count > 0u) {
        CHECK_EQ_U(report->status[report->count - 1u].status, status);
    }
    /* What rsp_session.c does with a failed installation: the profile dropped. */
    test_work_begins();
    (void)urdos_platform_profile_drop(test_card_platform(), slot);
    test_work_ends();
    CHECK(power_cycle() && slot_state(slot) == 0u && urdos_platform_free_pages(test_card_platform()) == free_before);
}

#define INSTANCE(aid_tail, more) \
    "30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 00 4F 09 A0 00 00 01 51 41 43 4C " aid_tail " " more " } "

static void test_download_refusals(void)
{
    /* clause 8.11's statuses: 3 bad-values, 2 invalid-parameter (tools/upp2prov.py refuses each, tests/test_upp_ara.py). */
    refused_download("A8{ A0{ 80 00 81 01 0A } A1{ 4F 08 A0 00 00 01 51 41 43 4C C4{ 01 00 00 } } } ", URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ 30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 01 4F 09 A0 00 00 01 51 41 43 4C 01 "
                     "82 03 00 00 00 C9 00 } } } ",
                     URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("00", "82 03 80 00 00 C9 00") "} } ", URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("00", "82 03 00 00 00 83 01 0F C9 00") "} } ", URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("00", "82 03 00 00 00 C9 00") INSTANCE("00", "82 03 00 00 00 C9 00") "} } ",
                     URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("00", "4F 08 A0 00 00 01 51 99 99 99 82 03 00 00 00 C9 00") "} } ",
                     URDOS_PE_INVALID_PARAMETER);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("00", "82 03 00 00 00 C9 00 30{ 04 05 80 E2 90 00 00 }") "} } ", URDOS_PE_BAD_VALUES);
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("01", "82 03 00 00 00 C9 00 EA{ 80 04 00 00 00 00 }") "} } ", URDOS_PE_BAD_VALUES);
    /* An ARA-C with the AID of an ARA-C of the ISD-A (one name space). */
    isda_c_first = true;
    refused_download("A8{ A0{ 80 00 81 01 0A } A2{ " INSTANCE("05", "82 03 00 00 00 C9 00") "} } ", URDOS_PE_BAD_VALUES);
    isda_c_first = false;
    printf("ara resident: 9 downloads refused by the card's interpreter, each by its status, nothing left\n");
}

void test_ara_resident(void)
{
    test_os_ara_m();
    test_install();
    test_isd_a();
    test_delete();
    test_process_data();
    test_install_cut(TEST_ON_STORE_PAGE);
    test_install_cut(TEST_ON_SLICE_SECTOR);
    test_download_cut(TEST_ON_SLICE_PAGE);
    test_download_cut(TEST_ON_SLICE_SECTOR);
    test_download_refusals();
}

/*
 * ---- the instances of the resident ARA in GET STATUS and SET STATUS; the ARA-M per logical interface ----
 *
 * GPCS v2.4 clause 11.4 (pages 183 to 186) and CIC v2.1 clause 5.6.2.3 (page 46): P1 '40' lists every instance of
 * the resident load file as an Application, its life cycle (Table 11-4), privileges and load file ('C4'); GPCS
 * v2.4 clause 11.10 (pages 217, 218) with CIC v2.1 clause 5.13.2.3 (pages 74, 75): SET STATUS locks and unlocks
 * it, and GPD_SPE_013 v1.1.0.10 clause 2.2.1 (page 20) takes a LOCKED one's rules out of the OS ARA-M's answers.
 * Each logical interface answers the rules of the profile enabled on it; the card holds one enabled profile
 * (urdos/mep.h URDOS_MEP_ENABLED_MAX), so the seam is held, two profiles' file systems beside one platform.
 */
void test_ara_status(void);

#define SSD_HEX "A000000151000001"
#define ARA_C3_HEX "A00000015141434C03"
#define ARA_C4_HEX "A00000015141434C04"
#define ARA_SEARCH "4F08" ELF_HEX
/* Table 11-36 with no tag list: '4F', '9F70', 'C5', and the 'EA' of TS 102 226 v19 clause 8.2.1.6.0 with no menu entry. */
#define ENTRY(aid_hex, lcs) "E3184F09" aid_hex "9F7001" lcs "C503000000EA028000"
/* A284: the same instance in GPCS v2.2.1 Table 11-35 (page 157), the deprecated format of P2 b2 clear. */
#define FLAT(aid_hex, lcs) "09" aid_hex lcs "00"
#define REF_W "E10A4F06A00000015104C100"
#define RULE_W "E211" REF_W "E303D00100"

/* The answer of the last sd_command, whole or its last octets, as hex text. */
static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return resp.len == n && memcmp(answer, want, n) == 0;
}

static bool answer_ends(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return resp.len >= n && memcmp(&answer[resp.len - n], want, n) == 0;
}

static unsigned get_status(uint8_t p1, uint8_t p2, const char *data)
{
    return sd_command(urdos_sd_get_status, 0xF2u, p1, p2, data);
}

static unsigned set_status(uint8_t p1, uint8_t p2, const char *aid)
{
    return sd_command(urdos_sd_set_status, 0xF0u, p1, p2, aid);
}

/* An ARA-C made on the profile's file system with `domain` its associated domain, as the package interpreter makes one. */
static void ara_c_of(const uint8_t *aid, size_t aid_len, uint8_t domain)
{
    urdos_ara_env env = env_of();
    urdos_ara_spec spec;
    uint8_t index = 0u;

    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_ARA_KIND_C;
    spec.aid_len = (uint8_t)aid_len;
    memcpy(spec.aid, aid, aid_len);
    spec.sd = domain;
    spec.life_cycle = URDOS_ARA_SELECTABLE;
    test_work_begins();
    CHECK_EQ_U(urdos_ara_create(&env, &spec, &index), URDOS_SW_OK);
    test_work_ends();
}

/* A domain of the profile rewritten: its privileges' second octet, and the domain it is associated with. */
static void domain_set(uint8_t index, uint8_t privileges_1, uint8_t associated)
{
    urdos_sd sd;

    CHECK(urdos_sd_read(card.fs, index, &sd));
    sd.privileges[1] = privileges_1;
    sd.associated = associated;
    test_work_begins();
    CHECK(urdos_sd_write(card.fs, index, &sd));
    test_work_ends();
}

static uint8_t ara_state(const uint8_t *aid, size_t aid_len)
{
    urdos_ara a;
    uint8_t index = 0u;

    return (urdos_ara_find(card.fs, aid, aid_len, &index) && urdos_ara_read(card.fs, index, &a)) ? a.life_cycle : 0u;
}

static bool refresh_tag(uint8_t tag[8])
{
    if (send("80CADF2000") != 0x9000u || out_len != 13u) {
        return false;
    }
    memcpy(tag, &out[3], 8u);
    return true;
}

/* ---- GET STATUS P1 '40': the instances after the domains and applets ---- */

static void test_status_listed(void)
{
    static const uint8_t ARA_C2_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x02u };

    fresh_with(IMAGE);
    use(false, MNO);
    /* No instance: the OS ARA-M is no Application of the profile's registry, nothing matches ('6A 88'). */
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x6A88u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x04u, ELF_HEX, ARA_M_HEX, ARA_C2_HEX, "000000", "C900"), 0x9000u);
    /* "fully or partially matches" (CIC v2.1 clause 5.6.2.3): the load file's AID as the search matches all three. */
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_M_HEX, "07") ENTRY(ARA_C_HEX, "07") ENTRY(ARA_C2_HEX, "03")));
    /* '4F 00': every Application, the instances last (after the domains; this image has no package area, so no applet). */
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F00"), 0x9000u);
    CHECK(answer_ends(ENTRY(ARA_M_HEX, "07") ENTRY(ARA_C_HEX, "07") ENTRY(ARA_C2_HEX, "03")));
    /* A tag list: 'C4' the resident load file, 'CC' the associated domain (Table 11-35b); 'CF' none, '8F' a domain's alone. */
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C_HEX "5C034FC4CC"), 0x9000u);
    CHECK(answer_is("E31F4F09" ARA_C_HEX "C408" ELF_HEX "CC08" TEST_MNO_SD));
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C2_HEX "5C04CF8F9F70"), 0x9000u);
    CHECK(answer_is("E3049F700103"));
    /* P1 '20' and '10': the resident load file, the OS's, is not listed (the card's own choice; UX-31). */
    CHECK_EQ_U(get_status(0x20u, 0x02u, ARA_SEARCH), 0x6A88u);
    CHECK_EQ_U(get_status(0x10u, 0x02u, ARA_SEARCH), 0x6A88u);
    /* '63 10' and P2 '03' (CIC v2.1 clause 5.6.2.2): one entry per answer, the cursor in the instances' places. */
    call.response_room = 30u;
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(ENTRY(ARA_M_HEX, "07")));
    CHECK_EQ_U(get_status(0x40u, 0x03u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(ENTRY(ARA_C_HEX, "07")));
    CHECK_EQ_U(get_status(0x40u, 0x03u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C2_HEX, "03")));
    CHECK_EQ_U(get_status(0x40u, 0x03u, ARA_SEARCH), 0x6A86u);
    /* The same through a GET STATUS of two subsets (P1 '60', A53's several()): the cursor of phase 1. */
    CHECK_EQ_U(get_status(0x60u, 0x02u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(ENTRY(ARA_M_HEX, "07")));
    CHECK_EQ_U(get_status(0x60u, 0x03u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(ENTRY(ARA_C_HEX, "07")));
    CHECK_EQ_U(get_status(0x60u, 0x03u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C2_HEX, "03")));
    /* An entry larger than the room: '64 00' with none (clause 5.6.2.4, as for the domains and applets). */
    call.response_room = 20u;
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x6400u);
    call.response_room = URDOS_RESPONSE_MAX;
    /*
     * A284: the deprecated format (P2 '00', GPCS v2.2.1 Table 11-35, page 157): the AID's length, the AID, the life cycle
     * and the first privilege octet; 12 octets an instance, paged by '01' alone and in P1 '60'; '20' the same '6A 88'.
     */
    CHECK_EQ_U(get_status(0x40u, 0x00u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(FLAT(ARA_M_HEX, "07") FLAT(ARA_C_HEX, "07") FLAT(ARA_C2_HEX, "03")));
    CHECK_EQ_U(get_status(0x40u, 0x00u, "4F00"), 0x9000u);
    CHECK(answer_ends(FLAT(ARA_M_HEX, "07") FLAT(ARA_C_HEX, "07") FLAT(ARA_C2_HEX, "03")));
    CHECK_EQ_U(get_status(0x20u, 0x00u, ARA_SEARCH), 0x6A88u);
    call.response_room = 12u;
    CHECK_EQ_U(get_status(0x40u, 0x00u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(FLAT(ARA_M_HEX, "07")));
    CHECK_EQ_U(get_status(0x40u, 0x03u, ARA_SEARCH), 0x6A86u); /* not the TLV listing's next */
    CHECK_EQ_U(get_status(0x60u, 0x00u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(FLAT(ARA_M_HEX, "07")));
    CHECK_EQ_U(get_status(0x60u, 0x01u, ARA_SEARCH), 0x6310u);
    CHECK(answer_is(FLAT(ARA_C_HEX, "07")));
    CHECK_EQ_U(get_status(0x60u, 0x01u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(FLAT(ARA_C2_HEX, "03")));
    CHECK_EQ_U(get_status(0x60u, 0x01u, ARA_SEARCH), 0x6A86u);
    call.response_room = 11u;
    CHECK_EQ_U(get_status(0x40u, 0x00u, ARA_SEARCH), 0x6400u);
    call.response_room = URDOS_RESPONSE_MAX;
    CHECK(ara_state(ARA_C2_AID, sizeof(ARA_C2_AID)) == URDOS_ARA_INSTALLED);
    printf("ara status: GET STATUS P1 '40' lists the resident ARA's instances (Table 11-36 and the deprecated Table 11-35, a tag "
           "list, '63 10' alone and with P1 '60')\n");
}

/* ---- SET STATUS: LOCKED and back, the OS ARA-M's answers before and after ---- */

static void test_status_lock(void)
{
    uint8_t tag[8];
    uint8_t tag2[8];

    fresh_with(IMAGE);
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(install(0x04u, ELF_HEX, ARA_M_HEX, ARA_C2_HEX, "000000", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_C_HEX, RULE_Z), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Z));
    CHECK(refresh_tag(tag));
    /* LOCKED (b8 of P2): its rules leave the ARA-M's [All] and [Specific], the tag moves, it is not selected. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C_HEX), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C_HEX, "87")));
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_X));
    CHECK_EQ_U(send("80CAFF500C" REF_Z "00"), 0x6A88u);
    CHECK(refresh_tag(tag2) && memcmp(tag, tag2, 8u) != 0);
    memcpy(tag, tag2, 8u);
    CHECK_EQ_U(send("00A4040009" ARA_C_HEX), 0x6A82u);
    /* CIC v2.1 clause 5.13.2.3: LOCKED again, or unlocking one not LOCKED, '69 85'. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C_HEX), 0x6985u);
    /* Back to "its Life Cycle State prior to becoming LOCKED" (b8 of P2 clear, the rest ignored). */
    CHECK_EQ_U(set_status(0x40u, 0x0Fu, ARA_C_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C_HEX), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C_HEX, "07")));
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C_HEX), 0x6985u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Z));
    CHECK_EQ_U(send("80CAFF500C" REF_Z "00"), 0x9000u);
    CHECK(data_is("FF5005E303D00101"));
    CHECK(refresh_tag(tag2) && memcmp(tag, tag2, 8u) != 0);
    CHECK_EQ_U(send("00A4040009" ARA_C_HEX), 0x9000u);
    /* An INSTALLED instance: LOCKED '83', back to '03'. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C2_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C2_HEX), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C2_HEX, "83")));
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C2_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C2_HEX), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C2_HEX, "03")));
    /* The profile's ARA-M instance is an Application too: LOCKED, its rules leave the set. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_M_HEX), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_Z));
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_M_HEX), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Z));
    /* P1 '60' "only locates Security Domains" (CIC v2.1 clause 5.13.2.3): an instance's AID '6A 88'; an AID nobody has '6A 88'. */
    CHECK_EQ_U(set_status(0x60u, 0x80u, ARA_C_HEX), 0x6A88u);
    CHECK_EQ_U(set_status(0x40u, 0x80u, "A00000015141434C0F"), 0x6A88u);
    /* An AID of 4 octets '6A 80' before any search. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, "A0000001"), 0x6A80u);
    CHECK_EQ_U(ara_state(ARA_C_AID, sizeof(ARA_C_AID)), URDOS_ARA_SELECTABLE);
    printf("ara status: SET STATUS locks and unlocks the resident ARA's instances; the OS ARA-M's [All], [Specific], tag and SELECT follow\n");
}

/* ---- The receiver: associated directly or indirectly, Global Lock, Global Registry; P1 '60' over a sub-hierarchy ---- */

static void test_status_receivers(void)
{
    static const uint8_t C3[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x03u };
    static const uint8_t C4[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x04u };
    urdos_sd sd;

    fresh_with(IMAGE);
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
    /* C3 of the first supplementary domain; C4 of the third, which is associated with the first (indirectly the first's). */
    ara_c_of(C3, sizeof(C3), SSD);
    domain_set(3u, 0x00u, SSD);
    ara_c_of(C4, sizeof(C4), 3u);
    use(false, SSD);
    /* Clause 11.4.2.3: the first supplementary domain sees its own and the third's, not the MNO-SD's. */
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C3_HEX, "07") ENTRY(ARA_C4_HEX, "07")));
    /* 'CC' (Table 11-36): each instance's own domain, the first supplementary domain's and the third's. */
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C3_HEX "5C01CC"), 0x9000u);
    CHECK(answer_is("E30ACC08" SSD_HEX));
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ARA_C4_HEX "5C01CC"), 0x9000u);
    CHECK(answer_is("E30ACC08A000000151000003"));
    /* CIC v2.1 clause 5.13.2.3: not associated and no Global Lock, '69 85'; directly and indirectly associated, locked. */
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C_HEX), 0x6985u);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C3_HEX), 0x9000u);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C4_HEX), 0x9000u);
    CHECK(ara_state(C3, sizeof(C3)) == 0x87u && ara_state(C4, sizeof(C4)) == 0x87u && ara_state(ARA_C_AID, sizeof(ARA_C_AID)) == 0x07u);
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C3_HEX), 0x9000u);
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C4_HEX), 0x9000u);
    /* With Global Lock (Table 11-7, second octet '08') the MNO-SD's ARA-C too; with Global Registry ('04') it is listed. */
    domain_set(SSD, 0x08u, MNO);
    use(false, SSD);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C_HEX), 0x9000u);
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C3_HEX, "07") ENTRY(ARA_C4_HEX, "07")));
    domain_set(SSD, 0x04u, MNO);
    use(false, SSD);
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_C_HEX, "07") ENTRY(ARA_C3_HEX, "07") ENTRY(ARA_C4_HEX, "07")));
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C_HEX), 0x6985u);
    domain_set(SSD, 0x00u, MNO);
    /*
     * P1 '60' from the MNO-SD on the first supplementary domain (Table 11-86's note, CIC v2.1 clause 5.13.2.3): the domain,
     * the third below it and both ARA-Cs LOCKED, one already LOCKED staying so; then all back; the MNO-SD's ARA-C untouched.
     */
    use(false, MNO);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ARA_C4_HEX), 0x9000u);
    CHECK_EQ_U(set_status(0x60u, 0x80u, SSD_HEX), 0x9000u);
    CHECK(ara_state(C3, sizeof(C3)) == 0x87u && ara_state(C4, sizeof(C4)) == 0x87u && ara_state(ARA_C_AID, sizeof(ARA_C_AID)) == 0x07u);
    CHECK(urdos_sd_read(card.fs, SSD, &sd) && (sd.life_cycle & 0x80u) != 0u);
    CHECK(urdos_sd_read(card.fs, 3u, &sd) && sd.life_cycle == 0x83u);
    CHECK_EQ_U(set_status(0x60u, 0x00u, SSD_HEX), 0x9000u);
    CHECK(ara_state(C3, sizeof(C3)) == 0x07u && ara_state(C4, sizeof(C4)) == 0x07u);
    CHECK(urdos_sd_read(card.fs, SSD, &sd) && sd.life_cycle == 0x07u);
    printf("ara status: the receiver of SET STATUS and GET STATUS: associated directly and indirectly, Global Lock, Global Registry, P1 '60'\n");
}

/* ---- The ISD-A's ARA-Cs: its own registry; no profile's domain reaches them ---- */

static void test_status_isd_a(void)
{
    /* As test_isd_a: the image with a second profile, whose platform has the room for the ISD-A's objects. */
    test_platform_objects = 40u;
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    test_platform_objects = 0u;
    enabled_slot = 0u;
    isd_a_made();
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ISDA_C_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ISDA_C_HEX, RULE_Y), 0x9000u);
    /* The ISD-A lists itself, then its ARA-C (its registry is its own). */
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F00"), 0x9000u);
    CHECK(answer_ends(ENTRY(ISDA_C_HEX, "07")));
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ISDA_C_HEX, "07")));
    CHECK_EQ_U(get_status(0x40u, 0x02u, "4F09" ISDA_C_HEX "5C02C4CC"), 0x9000u);
    CHECK(answer_is("E316C408" ELF_HEX "CC0AF05572644F5349534441"));
    /* The MNO-SD: no ARA of the platform in its registry, none it can lock. */
    use(false, MNO);
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x6A88u);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ISDA_C_HEX), 0x6A88u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_Y));
    /* The ISD-A locks its ARA-C: its rules leave the OS ARA-M's answers; unlocked, they come back. */
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(set_status(0x40u, 0x80u, ISDA_C_HEX), 0x9000u);
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ISDA_C_HEX, "87")));
    CHECK_EQ_U(get_status(0x40u, 0x00u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(FLAT(ISDA_C_HEX, "87")));
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4000"));
    CHECK_EQ_U(set_status(0x40u, 0x00u, ISDA_C_HEX), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_Y));
    printf("ara status: the ISD-A's ARA-C in the ISD-A's GET STATUS alone, locked and unlocked by it, the OS ARA-M following\n");
}

/* ---- Power cuts: SET STATUS of an ARA-C, and of a domain with its ARA-C (P1 '60'), all or nothing ---- */

/* SET STATUS in a transaction whose commit may be cut, as install_cut. */
static void set_status_cut(uint8_t p1, uint8_t p2, const char *aid)
{
    uint8_t data[20];
    urdos_command cmd;
    urdos_tx *tx = urdos_card_tx(&card);

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xF0u;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.data = data;
    cmd.data_len = (uint16_t)hex_bytes(aid, data, sizeof(data));
    resp.buf = answer;
    resp.len = 0u;
    if (urdos_tx_begin(tx)) {
        if (urdos_sd_set_status(&card, &call, &cmd, &resp) == URDOS_SW_OK) {
            (void)urdos_tx_commit(tx);
        } else {
            urdos_tx_abort(tx);
        }
    }
}

/*
 * After a cut: 0 nothing changed (the ARA-C SELECTABLE, its rule answered; with `domain` the domain SELECTABLE too), 1 all
 * of it (the ARA-C LOCKED and its rule left out; with `domain` the domain LOCKED), 2 anything else.
 */
static unsigned lock_state(const uint8_t *aid, size_t aid_len, bool domain)
{
    uint8_t lc = ara_state(aid, aid_len);
    urdos_sd sd;
    bool sd_locked = false;
    unsigned sw = all_rules();

    if (domain) {
        if (!urdos_sd_read(card.fs, SSD, &sd) || (sd.life_cycle != 0x07u && sd.life_cycle != 0x87u)) {
            return 2u;
        }
        sd_locked = sd.life_cycle == 0x87u;
    }
    if (lc == URDOS_ARA_SELECTABLE && (!domain || !sd_locked) && sw == 0x9000u && data_is("FF4026" RULE_X RULE_Z)) {
        return 0u;
    }
    if (lc == (URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT) && (!domain || sd_locked) && sw == 0x9000u && data_is("FF4013" RULE_X)) {
        return 1u;
    }
    return 2u;
}

static void test_status_cut(test_backing backing, bool domain)
{
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned long total;
    unsigned long k;
    unsigned s;
    unsigned bad = 0u;
    const uint8_t p1 = domain ? 0x60u : 0x40u;
    const char *aid = domain ? SSD_HEX : ARA_C_HEX;

    fresh_on(backing, IMAGE);
    CHECK(power_cycle());
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_X), 0x9000u);
    if (domain) {
        /* The ARA-C of the first supplementary domain, which P1 '60' on that domain takes with it. */
        ara_c_of(ARA_C_AID, sizeof(ARA_C_AID), SSD);
        {
            urdos_ara_env env = env_of();
            uint8_t index = 0u;
            uint8_t rule[40];
            size_t n = hex_bytes(RULE_Z, rule, sizeof(rule));

            CHECK(urdos_ara_find(card.fs, ARA_C_AID, sizeof(ARA_C_AID), &index));
            test_work_begins();
            CHECK_EQ_U(urdos_ara_store_rule(&env, index, rule, n), URDOS_SW_OK);
            test_work_ends();
        }
    } else {
        CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_C_HEX, "00", "C900"), 0x9000u);
        CHECK_EQ_U(perso_store(ARA_C_HEX, RULE_Z), 0x9000u);
    }
    CHECK(power_cycle() && lock_state(ARA_C_AID, sizeof(ARA_C_AID), domain) == 0u);
    memcpy(saved, card_flash.bytes, sizeof(saved));
    total = card_flash.ops;
    set_status_cut(p1, 0x80u, aid);
    total = card_flash.ops - total;
    CHECK(power_cycle() && lock_state(ARA_C_AID, sizeof(ARA_C_AID), domain) == 1u);
    for (k = 1u; k <= total; k++) {
        for (s = 0u; s < 3u; s++) {
            unsigned got;

            memcpy(card_flash.bytes, saved, sizeof(saved));
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            card_flash.cut_at = card_flash.ops + k;
            card_flash.style = styles[s];
            set_status_cut(p1, 0x80u, aid);
            card_flash.cut_at = 0u;
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            got = lock_state(ARA_C_AID, sizeof(ARA_C_AID), domain);
            seen[got]++;
            CHECK(got != 2u);
            if (got == 2u && ++bad >= 8u) {
                return;
            }
            /* Not locked: the command again, whole; locked: unlocked again, whole. */
            if (k % 8u == 0u || k + 2u > total) {
                use(false, MNO);
                CHECK_EQ_U(set_status(p1, (got == 0u) ? 0x80u : 0x00u, aid), 0x9000u);
                CHECK_EQ_U(lock_state(ARA_C_AID, sizeof(ARA_C_AID), domain), (got == 0u) ? 1u : 0u);
            }
        }
    }
    printf("ara status, %s: SET STATUS P1 '%02X' (%s) cut at each of %lu flash operations in 3 styles: %u times none, %u times whole, "
           "%u otherwise\n",
           test_backing_name(backing), (unsigned)p1, domain ? "a domain and its ARA-C" : "an ARA-C", total, seen[0], seen[1], seen[2]);
}

/* ---- A LOCKED instance in a downloaded package (TCA v3.4.1 clause 8.7.3, page 62: lifeCycleState, b1 to b7 kept) ---- */

#define APP_LOCKED                                                                                                      \
    "A8{ A0{ 80 00 81 01 0A } A2{ "                                                                                     \
    "30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 00 4F 09 A0 00 00 01 51 41 43 4C 00 82 03 00 00 00 " \
    "C9 00 30{ 04 1A 80 E2 90 00 15 F0 13 E2 11 E1 0A 4F 06 A0 00 00 01 51 01 C1 00 E3 03 D0 01 01 } } "               \
    "30{ 4F 08 A0 00 00 01 51 41 43 4C 4F 09 A0 00 00 01 51 41 43 4C 00 4F 09 A0 00 00 01 51 41 43 4C 01 82 03 00 00 00 " \
    "83 01 87 C9 00 30{ 04 1A 80 E2 90 00 15 F0 13 E2 11 E1 0A 4F 06 A0 00 00 01 51 03 C1 00 E3 03 D0 01 01 } } } } "

static void test_status_downloaded_locked(void)
{
    uint16_t slot;

    if (!package_made(APP_LOCKED)) {
        CHECK(false);
        return;
    }
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    enabled_slot = 0u;
    test_work_begins();
    CHECK(urdos_platform_profile_drop(test_card_platform(), TEST_SLOT_SECOND) == URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle());
    slot = free_slot();
    CHECK(slot != 0xFFFFu && download(slot));
    if (slot == 0xFFFFu || !switch_to(slot)) {
        CHECK(false);
        return;
    }
    /* Made LOCKED with its processData's rule stored: not selected, its rule not answered (clause 2.2.1). */
    CHECK_EQ_U(ara_state(ARA_C_AID, sizeof(ARA_C_AID)), 0x87u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4013" RULE_X));
    CHECK_EQ_U(send("00A4040009" ARA_C_HEX), 0x6A82u);
    use(false, MNO);
    CHECK_EQ_U(get_status(0x40u, 0x02u, ARA_SEARCH), 0x9000u);
    CHECK(answer_is(ENTRY(ARA_M_HEX, "07") ENTRY(ARA_C_HEX, "87")));
    /* Unlocked by the profile's MNO-SD: SELECTABLE as b1 to b7 had it, its rule answered. */
    CHECK_EQ_U(set_status(0x40u, 0x00u, ARA_C_HEX), 0x9000u);
    CHECK_EQ_U(all_rules(), 0x9000u);
    CHECK(data_is("FF4026" RULE_X RULE_Z));
    CHECK_EQ_U(send("00A4040009" ARA_C_HEX) & 0xFF00u, 0x9000u);
    CHECK(switch_to(0u));
    printf("ara status: a downloaded PE-Application's LOCKED ARA-C: its rule left out, listed '87', unlocked by SET STATUS, its rule back\n");
}

/*
 * ---- each logical interface answers the rules of the profile enabled on it ----
 *
 * The card offers one LSI for enabled profiles (urdos/mep.h URDOS_MEP_ENABLED_MAX: the platform mounts one enabled
 * profile), so no command reaches a second one. The seam is held instead: the OS ARA-M's sources are taken from
 * the card of the interface (core/src/ara.c env_of: its file system, the one platform, its own RAM tag), here a
 * second card of the same platform whose file system is a second profile's, mounted beside the enabled one.
 */
static urdos_card second_card;
static urdos_profile second_profile;
static uint16_t second_table[PROFILE_ROOM];
static urdos_fs second_fs;

static bool response_is(const urdos_ara_env *env, const urdos_ara_query *q, unsigned want_sw, const char *hex)
{
    uint8_t got_buf[300];
    uint8_t want[300];
    uint16_t got = 0u;
    uint32_t total = 0u;
    size_t n = hex_bytes(hex, want, sizeof(want));
    urdos_sw sw = urdos_ara_response(env, q, 0u, got_buf, (uint16_t)sizeof(got_buf), &got, &total);

    return (unsigned)sw == want_sw && (want_sw != 0x9000u || (got == n && total == n && memcmp(got_buf, want, n) == 0));
}

static void test_two_interfaces(void)
{
    urdos_ara_env one;
    urdos_ara_env two;
    urdos_ara_query all;
    urdos_ara_query specific;
    uint8_t ref[40];
    uint8_t rule[40];
    uint8_t tag_one[8];
    uint8_t tag_two[8];
    uint8_t tag[8];
    uint8_t index = 0u;
    uint16_t slot;
    struct urdos_platform *p;

    if (!package_made(APP_ELEMENT)) {
        CHECK(false);
        return;
    }
    test_platform_objects = 40u;
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    test_platform_objects = 0u;
    enabled_slot = 0u;
    p = test_card_platform();
    if (p == NULL) {
        CHECK(false);
        return;
    }
    test_work_begins();
    CHECK(urdos_platform_profile_drop(p, TEST_SLOT_SECOND) == URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(power_cycle());
    isd_a_made();
    use(true, URDOS_ISD_A_INDEX);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ISDA_C_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ISDA_C_HEX, RULE_Y), 0x9000u);
    /* The enabled profile's ARA-M instance with RULE_W; the second profile's PE-Application gives RULE_X and RULE_Z. */
    use(false, MNO);
    CHECK_EQ_U(install(0x0Cu, ELF_HEX, ARA_M_HEX, ARA_M_HEX, "00", "C900"), 0x9000u);
    CHECK_EQ_U(perso_store(ARA_M_HEX, RULE_W), 0x9000u);
    slot = free_slot();
    CHECK(slot != 0xFFFFu && download(slot));
    test_work_begins();
    CHECK(urdos_platform_profile_open(p, slot, &second_profile, second_table, PROFILE_ROOM) == URDOS_PLATFORM_OK &&
          urdos_fs_mount(&second_fs, &second_profile.slice.storage) == URDOS_FS_OK);
    test_work_ends();
    /* The interface of the enabled profile, and a second card of the same platform on the second profile. */
    test_work_begins();
    one = urdos_ara_card_env(&card);
    CHECK_EQ_U(urdos_ara_refresh_tag(&one, tag_one), URDOS_SW_OK);
    test_work_ends();
    second_card = card;
    second_card.fs = &second_fs;
    memset(&second_card.ara, 0, sizeof(second_card.ara));
    two = urdos_ara_card_env(&second_card);
    CHECK(one.fs == card.fs && two.fs == &second_fs && one.platform == &p->fs && two.platform == one.platform);
    CHECK(one.tag == &card.ara.tag && two.tag == &second_card.ara.tag && two.scratch == second_card.ara.scratch);
    memset(&all, 0, sizeof(all));
    all.what = URDOS_ARA_ALL;
    all.sha256 = true;
    all.dodf2 = true;
    specific = all;
    specific.what = URDOS_ARA_SPECIFIC;
    specific.ref_do = ref;
    /* Each answers its own profile's rules with the ISD-A's, never the other's. */
    CHECK(response_is(&one, &all, 0x9000u, "FF4026" RULE_W RULE_Y));
    CHECK(response_is(&two, &all, 0x9000u, "FF4039" RULE_X RULE_Z RULE_Y));
    specific.ref_do_len = hex_bytes(REF_X, ref, sizeof(ref)) - 2u;
    memmove(ref, &ref[2], specific.ref_do_len);
    CHECK(response_is(&one, &specific, 0x6A88u, ""));
    CHECK(response_is(&two, &specific, 0x9000u, "FF5005E303D00101"));
    specific.ref_do_len = hex_bytes(REF_W, ref, sizeof(ref)) - 2u;
    memmove(ref, &ref[2], specific.ref_do_len);
    CHECK(response_is(&one, &specific, 0x9000u, "FF5005E303D00100"));
    CHECK(response_is(&two, &specific, 0x6A88u, ""));
    /* Each its own refresh tag: a rule of the second profile moves the second's, not the first's. */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_refresh_tag(&two, tag_two), URDOS_SW_OK);
    CHECK(urdos_ara_find(&second_fs, ARA_C_AID, sizeof(ARA_C_AID), &index));
    /* Page 55's '6A 89' within one interface's set: RULE_W is the first profile's, not the second's; RULE_Y the ISD-A's, both. */
    CHECK_EQ_U(urdos_ara_store_rule(&two, index, rule, hex_bytes(RULE_W, rule, sizeof(rule))), URDOS_SW_OK);
    CHECK_EQ_U(urdos_ara_store_rule(&two, index, rule, hex_bytes("E211" REF_Y "E303D00101", rule, sizeof(rule))), URDOS_SW_FILE_ID_EXISTS);
    CHECK_EQ_U(urdos_ara_store_rule(&one, URDOS_ARA_M, rule, hex_bytes("E211" REF_Z "E303D00101", rule, sizeof(rule))), URDOS_SW_OK);
    CHECK_EQ_U(urdos_ara_refresh_tag(&two, tag), URDOS_SW_OK);
    CHECK(memcmp(tag, tag_two, 8u) != 0);
    test_work_ends();
    CHECK(response_is(&two, &all, 0x9000u, "FF404C" RULE_X RULE_Z RULE_W RULE_Y));
    CHECK(response_is(&one, &all, 0x9000u, "FF4039" RULE_W "E211" REF_Z "E303D00101" RULE_Y));
    urdos_platform_profile_close(&second_profile);
    printf("ara status: two interfaces at the seam (one enabled profile per LSI, URDOS_MEP_ENABLED_MAX %u): each its own profile's rules, "
           "the ISD-A's in both, its own tag and '6A 89'\n",
           (unsigned)URDOS_MEP_ENABLED_MAX);
}

void test_ara_status(void)
{
    test_status_listed();
    test_status_lock();
    test_status_receivers();
    test_status_isd_a();
    test_status_cut(TEST_ON_STORE_PAGE, false);
    test_status_cut(TEST_ON_SLICE_SECTOR, false);
    test_status_cut(TEST_ON_STORE_PAGE, true);
    test_status_cut(TEST_ON_SLICE_SECTOR, true);
    test_status_downloaded_locked();
    test_two_interfaces();
}
