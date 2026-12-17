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
 * UrdOS tests: INSTALL in its every role (core/src/sd_install.c) and DELETE in its every form
 * (core/src/sd_delete.c, B4), on the card of tests/support.c (the reference profile on a platform: the MNO-SD '82 DC 00'
 * with Authorized Management and Global Delete, supplementary domains 1 SELECTABLE, 2 LOCKED, 3 INSTALLED without it),
 * with the card's applet runtime given as a port gives it, a domain 4 with Authorized Management ('80 C0 00',
 * PERSONALIZED, extradited to itself) and the ISD-A beside it, as tests/test_sd_load.c makes them.
 *
 * The handlers are called as both transports call them (urdos_sd_call), each command in a transaction of its own as
 * the card's command frame has it; tests/test_sd_install.py sends the same commands through the card's SCP03 with
 * pySim's encodings and reads GET STATUS with pySim's decoders after each, and over SCP80 with the Proof of Receipt.
 *
 * What is held: Table 11-41 enumerated against a transcription; Tables 11-43 to 11-47 and 11-49 to 11-52 with each
 * length at its bounds; every refusal of CIC v2.1 clauses 5.3 and 5.8 the card has, each with what it leaves (nothing);
 * the privileges at INSTALL (UICC Configuration v2.0 clause 3.1.1, SGP.02 v4.3 Table 233); the supplementary domain
 * made from the domain load file and its parameters (CIC v2.1 Table 3-4, Table 3-5 row by row); the UICC System
 * Specific Parameters (TS 102 226 v19 clause 8.2.1.3.2) through the two parsers that read them; the TS 103 481 v16.6
 * cases run here (case_6_5_3_1_1, case_6_5_3_2_9, _11, _12, _14, _24); DELETE of a domain, a load file, a load file and
 * its applets, a hierarchy, Self-Removal, a key; the power cut at every flash operation of an INSTALL and of a DELETE.
 *
 * An applet's own installation is the runtime's (urdos/applet_rt.h urdos_applet_rt_install). The instance
 * is made, its registry entry kept with it (the associated domain, life cycle, privileges, 'CF', 'C8',
 * 'C7', 'EA', '5F20'), its Toolkit Registry entry made from 'EA' '80', selected, made selectable,
 * extradited, updated and deleted (test_applet_life, test_applet_roles, test_applet_with_load_file), and
 * the power cut held at every flash operation of an applet's INSTALL [for install and make selectable]
 * and its DELETE. AID1 of TS 103 481 v16.6 is the Executable Module's own AID: the test applet registers
 * under the name its module gives it, so its instance takes no other AID.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "rt_fixture.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "support.h"
#include "urdos/tdea.h"
#include "urdos/area.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/ota.h"
#include "urdos/ota_counter.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/toolkit.h"

#define UNITS 256u
#define PKG_UNITS 64u
#define HEAP_UNITS 16u
#define ISDA URDOS_AREA_ISDA
#define MNO 0u
#define SSD_SELECTABLE 1u
#define SSD_LOCKED 2u
#define SSD_INSTALLED 3u
#define SSD_AM 4u
#define PKG_OBJECTS FX_OBJECTS
#define PKG_FWLIB FX_LIB
#define PKG_FWSERVER FX_SERVER

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;

static const uint8_t MNO_SD[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x00u };
static const uint8_t ISD_A[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
static const uint8_t SD_ELF[] = URDOS_SD_LOAD_FILE_AID;
static const uint8_t SD_MODULE[] = URDOS_SD_MODULE_AID;
/* The domains these tests make: test AIDs under the proprietary category 'F0'. */
static const uint8_t NEW_X[] = { 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x58u };
static const uint8_t NEW_Y[] = { 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x59u };
static const uint8_t NEW_Z[] = { 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x5Au };
static const uint8_t APPLET_1[] = { 0xF0u, 0x47u, 0x32u, 0x41u, 0x50u, 0x50u, 0x31u };
static const uint8_t ISD_R[] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };

/* ---- the card (as tests/test_sd_load.c has it) ---- */

static void place_give(void)
{
    fx_runtime_give(fx_api_stub);
}

static void card_with(test_backing backing)
{
    struct urdos_platform *p;
    urdos_sd sd;

    fresh_on(backing, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SECOND_PROFILE);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    test_work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(ISD_A);
    memcpy(sd.aid, ISD_A, sizeof(ISD_A));
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = 0xC0u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    CHECK_EQ_U(urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &sd), URDOS_FS_OK);
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK);
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    CHECK(urdos_platform_area_create(p, 0u, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    sd.aid_len = sizeof(MNO_SD);
    memcpy(sd.aid, MNO_SD, sizeof(MNO_SD));
    sd.aid[7] = SSD_AM;
    sd.associated = SSD_AM;
    CHECK_EQ_U(urdos_sd_create(card.fs, SSD_AM, &sd), URDOS_FS_OK);
    test_work_ends();
    place_give();
}

/* Neither a domain's record nor a counters' object at `index`. */
static bool index_free_of_both(uint8_t index)
{
    return urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), index) == URDOS_OBJECT_NONE &&
           urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), index) == URDOS_OBJECT_NONE;
}

/*
 * Every domain of the profile with the object of its OTA counters, and no such
 * object without its domain (core/src/sd.c urdos_sd_create and urdos_sd_remove).
 */
static bool domains_with_counters(void)
{
    uint8_t i;
    bool ok = true;

    for (i = 0u; i < URDOS_SD_MAX; i++) {
        ok = ok && (urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), i) != URDOS_OBJECT_NONE) ==
                       (urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), i) != URDOS_OBJECT_NONE);
    }
    return ok;
}

static urdos_sd_call call_of(urdos_sd_transport transport, uint8_t domain, bool platform)
{
    urdos_sd_call c;

    memset(&c, 0, sizeof(c));
    c.transport = transport;
    c.domain = domain;
    c.platform = platform;
    c.key_domain = domain;
    c.key_version = (transport == URDOS_SD_BY_SCP80) ? 0x02u : 0x30u;
    c.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    c.response_room = URDOS_RESPONSE_MAX;
    return c;
}

/*
 * A232, TS 102 226 v19 clause 8.2.1.0 Table 8.1, TS 31.116 v19 clause 6: how command() sends a command of
 * the MNO-SD with its SCP80 call. 0: its handler, as the receiver calls it; 1 and 2: the MNO-SD's command
 * session of a secured packet (core/src/rfm.c), its message handed to the receiver at TAR '00 00 00' in the
 * compact format (the command, then GET RESPONSE) or at 'B2 01 00' in the expanded format (its C-APDU with
 * Le '00'), the packet's SPI1 with a CC and ciphering and its key version '02' as core/src/ota.c leaves them
 * (tests/test_rfm_rows.c does the same). The answer's status and data come back as the handler's would.
 */
static unsigned through;
/* The rows of Table 8.1 and the roles of INSTALL (P1 b7 to b1 as sent) that went through a session, per format. */
static unsigned through_rows[3];
static unsigned through_roles[3][128];
static unsigned through_count[3];

static unsigned in_session(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    static const uint8_t COMPACT_TAR[3] = { 0x00u, 0x00u, 0x00u };
    static const uint8_t EXPANDED_TAR[3] = { 0xB2u, 0x01u, 0x00u };
    static uint8_t message[300];
    static uint8_t reply[URDOS_OTA_ANSWER_MAX];
    urdos_rfm_receiver r;
    uint16_t reply_len = 0u;
    size_t n = 0u;
    size_t at;
    size_t apdu_len = 5u + len + ((through == 2u) ? 1u : 0u);

    CHECK(len <= 0xFFu);
    memset(&r, 0, sizeof(r));
    if (!urdos_rfm_domain_receiver_find(card.fs, (through == 1u) ? COMPACT_TAR : EXPANDED_TAR, &r) || len > 0xFFu) {
        CHECK(false);
        return 0u;
    }
    if (through == 2u) {
        message[n++] = 0xAAu;
        if (2u + (apdu_len >= 0x80u ? 1u : 0u) + apdu_len >= 0x80u) {
            message[n++] = 0x81u;
        }
        message[n++] = (uint8_t)(2u + (apdu_len >= 0x80u ? 1u : 0u) + apdu_len);
        message[n++] = 0x22u;
        if (apdu_len >= 0x80u) {
            message[n++] = 0x81u;
        }
        message[n++] = (uint8_t)apdu_len;
    }
    message[n++] = 0x80u;
    message[n++] = ins;
    message[n++] = p1;
    message[n++] = p2;
    message[n++] = (uint8_t)len;
    if (len > 0u) {
        memcpy(&message[n], data, len);
        n += len;
    }
    if (through == 2u) {
        message[n++] = 0x00u;
    } else {
        static const uint8_t GET_RESPONSE[] = { 0x00u, 0xC0u, 0x00u, 0x00u, 0x00u };

        memcpy(&message[n], GET_RESPONSE, sizeof(GET_RESPONSE));
        n += sizeof(GET_RESPONSE);
    }
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kic = 0x22u;
    card.ota.packet_kid = 0x22u;
    test_work_begins();
    r.base.process(&r.base, &card, message, (uint16_t)n, reply, sizeof(reply), &reply_len);
    test_work_ends();
    answer_len = 0u;
    if (through == 1u) {
        /* Table 5.1: the count, the last status, its data. GET RESPONSE after a command that left nothing is '69 85'. */
        CHECK(reply_len >= 3u);
        if (reply_len < 3u) {
            return 0u;
        }
        if (reply[0] == 2u && reply[1] == 0x69u && reply[2] == 0x85u && reply_len == 3u) {
            return 0x9000u;
        }
        answer_len = (uint16_t)(reply_len - 3u);
        memcpy(answer, &reply[3], answer_len);
        return ((unsigned)reply[1] << 8) | reply[2];
    }
    /* 'AB' L '80 01 01' '23' L data SW (Table 5.10, the definite form): the R-APDU of the one C-APDU. */
    at = (reply_len > 1u && reply[1] == 0x81u) ? 3u : ((reply_len > 1u && reply[1] == 0x82u) ? 4u : 2u);
    at += 3u;
    CHECK(reply_len > at + 3u && reply[0] == 0xABu && reply[at] == 0x23u);
    if (reply_len <= at + 3u || reply[at] != 0x23u) {
        return 0u;
    }
    at++;
    if (reply[at] == 0x81u) {
        at++;
    } else if (reply[at] == 0x82u) {
        at += 2u;
    }
    at++;
    answer_len = (uint16_t)(reply_len - at - 2u);
    memcpy(answer, &reply[at], answer_len);
    return ((unsigned)reply[reply_len - 2u] << 8) | reply[reply_len - 1u];
}

static unsigned command(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                        size_t len)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    /*
     * Row A232: the MNO-SD's commands over SCP80 through its command session, when that is asked for: those of
     * call_of's call (its own keys of version '02', authenticated), and with a data field (an empty one is no short
     * APDU of case 3 or 4: the handler's refusal of it is the handler's test).
     */
    if (through != 0u && call->transport == URDOS_SD_BY_SCP80 && call->domain == MNO && !call->platform && call->key_domain == MNO &&
        call->key_version == 0x02u && call->level == (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC) && len > 0u &&
        handler == urdos_domain_handler((int)urdos_ram_command_of(ins, p1, p2))) {
        through_rows[through] |= 1u << (unsigned)urdos_ram_command_of(ins, p1, p2);
        through_count[through]++;
        if (ins == 0xE6u) {
            through_roles[through][p1 & 0x7Fu]++;
        }
        return in_session(ins, p1, p2, data, len);
    }
    resp.buf = answer;
    resp.len = 0u;
    test_work_begins();
    sw = handler(&card, call, &cmd, &resp);
    test_work_ends();
    answer_len = resp.len;
    return sw;
}

/* A '90 00' that answers the single '00' (GPCS v2.4 clauses 11.2.3.1 and 11.5.3.1; CIC v2.1 clause 5.8.2.4). */
static bool done_00(unsigned sw)
{
    return sw == 0x9000u && answer_len == 1u && answer[0] == 0x00u;
}

/* ---- the data fields ---- */

static size_t put_lv(uint8_t *d, size_t at, const uint8_t *v, size_t n)
{
    d[at++] = (uint8_t)n;
    if (n != 0u) {
        memcpy(&d[at], v, n);
    }
    return at + n;
}

/* Table 11-43: ELF, module, application AID, privileges, install parameters, token. */
static size_t for_install_data(uint8_t *d, const uint8_t *elf, size_t elf_len, const uint8_t *module, size_t module_len, const uint8_t *aid,
                               size_t aid_len, const uint8_t *priv, size_t priv_len, const uint8_t *params, size_t params_len, size_t token_len)
{
    static const uint8_t token[4] = { 0x01u, 0x02u, 0x03u, 0x04u };
    size_t at = 0u;

    at = put_lv(d, at, elf, elf_len);
    at = put_lv(d, at, module, module_len);
    at = put_lv(d, at, aid, aid_len);
    at = put_lv(d, at, priv, priv_len);
    at = put_lv(d, at, params, params_len);
    return put_lv(d, at, token, token_len);
}

static unsigned install_sd(const urdos_sd_call *call, uint8_t p1, const uint8_t *aid, size_t aid_len, const uint8_t *priv, size_t priv_len,
                           const uint8_t *params, size_t params_len)
{
    uint8_t d[255];
    size_t len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), aid, aid_len, priv, priv_len, params, params_len, 0u);

    return command(urdos_sd_install, call, 0xE6u, p1, 0x00u, d, len);
}

/* Table 11-44 (make selectable), 11-45 (extradition), 11-46 (registry update), 11-47 (personalization). */
static unsigned make_selectable(const urdos_sd_call *call, const uint8_t *aid, size_t aid_len, uint8_t priv, const uint8_t *params, size_t params_len)
{
    uint8_t d[128];
    size_t at = 0u;

    d[at++] = 0x00u;
    d[at++] = 0x00u;
    at = put_lv(d, at, aid, aid_len);
    at = put_lv(d, at, &priv, 1u);
    at = put_lv(d, at, params, params_len);
    d[at++] = 0x00u;
    return command(urdos_sd_install, call, 0xE6u, 0x08u, 0x00u, d, at);
}

static unsigned extradite(const urdos_sd_call *call, const uint8_t *to, size_t to_len, const uint8_t *aid, size_t aid_len)
{
    uint8_t d[64];
    size_t at = 0u;

    at = put_lv(d, at, to, to_len);
    d[at++] = 0x00u;
    at = put_lv(d, at, aid, aid_len);
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    return command(urdos_sd_install, call, 0xE6u, 0x10u, 0x00u, d, at);
}

static unsigned registry_update(const urdos_sd_call *call, const uint8_t *to, size_t to_len, const uint8_t *aid, size_t aid_len, const uint8_t *priv,
                                size_t priv_len, const uint8_t *params, size_t params_len)
{
    uint8_t d[128];
    size_t at = 0u;

    at = put_lv(d, at, to, to_len);
    d[at++] = 0x00u;
    at = put_lv(d, at, aid, aid_len);
    at = put_lv(d, at, priv, priv_len);
    at = put_lv(d, at, params, params_len);
    d[at++] = 0x00u;
    return command(urdos_sd_install, call, 0xE6u, 0x40u, 0x00u, d, at);
}

static unsigned personalize(const urdos_sd_call *call, const uint8_t *aid, size_t aid_len)
{
    uint8_t d[32];
    size_t at = 0u;

    d[at++] = 0x00u;
    d[at++] = 0x00u;
    at = put_lv(d, at, aid, aid_len);
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    return command(urdos_sd_install, call, 0xE6u, 0x20u, 0x00u, d, at);
}

/* DELETE [card content] of an AID ('4F'), with P2. */
static unsigned delete_aid(const urdos_sd_call *call, uint8_t p2, const uint8_t *aid, size_t aid_len)
{
    uint8_t d[24];

    d[0] = 0x4Fu;
    d[1] = (uint8_t)aid_len;
    memcpy(&d[2], aid, aid_len);
    return command(urdos_sd_delete, call, 0xE4u, 0x00u, p2, d, 2u + aid_len);
}

/* The domain of an AID on the profile's file system: its index, or 0xFF. */
static uint8_t index_of(const uint8_t *aid, size_t aid_len)
{
    uint8_t index = 0xFFu;
    urdos_sd sd;

    if (!urdos_sd_by_aid(card.fs, aid, (uint8_t)aid_len, &index) || !urdos_sd_read(card.fs, index, &sd) || sd.aid_len != aid_len) {
        return 0xFFu;
    }
    return index;
}

static bool sd_of(const uint8_t *aid, size_t aid_len, urdos_sd *sd)
{
    uint8_t i = index_of(aid, aid_len);

    return i != 0xFFu && urdos_sd_read(card.fs, i, sd);
}

/* ---- loads (B2's, as tests/test_sd_load.c drives them) ---- */

static uint8_t package_aid(fx_id package, uint8_t *aid)
{
    return fx_aid(fx_octets(package), fx_size(package), aid);
}

static uint8_t load_file[8192];

static unsigned load_package(const urdos_sd_call *call, fx_id package)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t data[64];
    uint8_t aid_len = package_aid(package, aid);
    size_t size = fx_size(package);
    size_t total = 0u;
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw;

    data[0] = aid_len;
    memcpy(&data[1], aid, aid_len);
    memset(&data[1u + aid_len], 0, 4u);
    sw = command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, 1u + aid_len + 4u);
    if (sw != 0x9000u) {
        return sw;
    }
    load_file[total++] = 0xC4u;
    if (size < 0x80u) {
        load_file[total++] = (uint8_t)size;
    } else if (size < 0x100u) {
        load_file[total++] = 0x81u;
        load_file[total++] = (uint8_t)size;
    } else {
        load_file[total++] = 0x82u;
        load_file[total++] = (uint8_t)(size >> 8);
        load_file[total++] = (uint8_t)size;
    }
    memcpy(&load_file[total], fx_octets(package), size);
    total += size;
    while (at < total && sw == 0x9000u) {
        size_t n = (total - at < 240u) ? total - at : 240u;

        sw = command(urdos_sd_load, call, 0xE8u, (at + n == total) ? 0x80u : 0x00u, number++, &load_file[at], n);
        at += n;
    }
    return sw;
}

static urdos_area *package_area(uint16_t owner)
{
    return urdos_applet_rt_area(&card, owner, URDOS_AREA_PACKAGE);
}

static bool entry_of(uint16_t owner, uint8_t package, urdos_load_file_record *e)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len = package_aid(package, aid);
    urdos_area *a = package_area(owner);
    uint8_t i;

    for (i = 0u; a != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(a, i, e) && e->aid_len == aid_len && memcmp(e->aid, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* ---- Table 11-41 ---- */

static void test_role_table(void)
{
    /* GPCS v2.4 Table 11-41 (page 188) and CIC v2.1 clause 5.8.2.1's list (page 50), transcribed again: P1, built. */
    static const struct {
        uint8_t p1;
        bool built;
    } PRINTED[] = { { 0x02u, true }, { 0x04u, true }, { 0x08u, true }, { 0x0Cu, true }, { 0x0Eu, false }, { 0x10u, true }, { 0x20u, true }, { 0x40u, true } };
    unsigned v;
    unsigned roles = 0u;

    for (v = 0u; v < 256u; v++) {
        bool built = true;
        urdos_install_role r = urdos_install_role_of((uint8_t)v, &built);
        size_t k;
        bool listed = false;

        for (k = 0u; k < sizeof(PRINTED) / sizeof(PRINTED[0]); k++) {
            if (PRINTED[k].p1 == v) {
                listed = true;
                CHECK_EQ_U((unsigned)r, v);
                CHECK(built == PRINTED[k].built);
                roles++;
            }
        }
        if (!listed) {
            CHECK_EQ_U((unsigned)r, (unsigned)URDOS_INSTALL_NO_ROLE);
            CHECK(!built);
        }
    }
    CHECK_EQ_U(roles, 8u);
}

/* ---- the parsers of 'EA' and Table 3-5 ---- */

static void test_parsers(void)
{
    /* TS 103 481 v16.6 case 6.5.3.2.3's 'EA' (page 82): two menu entries, TAR '01 02 03'. */
    static const uint8_t EA[] = { 0x80u, 0x0Fu, 0x01u, 0x00u, 0x10u, 0x02u, 0x01u, 0x01u, 0x03u, 0x02u, 0x00u, 0x00u, 0x03u, 0x01u, 0x02u, 0x03u, 0x00u,
                                  0x81u, 0x04u, 0x00u, 0x01u, 0x00u, 0x00u,
                                  0x82u, 0x0Bu, 0x07u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0x01u, 0xFFu, 0x00u };
    urdos_install_toolkit tk;
    urdos_install_access ad;
    const uint8_t *v = NULL;
    uint8_t n = 0u;
    size_t at = 0u;
    size_t cut;
    unsigned policy;

    CHECK_EQ_U(urdos_install_toolkit_of(EA, sizeof(EA), &tk), URDOS_INSTALL_PARAMS_OK);
    CHECK(tk.priority == 0x01u && tk.timers == 0u && tk.text_len == 0x10u && tk.menus == 2u && tk.menu[1] == 0x01u && tk.menu[3] == 0x02u);
    CHECK(tk.channels == 0u && tk.msl_len == 0u && tk.tar_count == 1u && tk.tars[2] == 0x03u && tk.services_given && tk.services == 0u);
    CHECK_EQ_U(urdos_install_access_of(EA, sizeof(EA), false, NULL, 0u, &ad), URDOS_INSTALL_PARAMS_OK);
    CHECK(ad.aid_len == 0u && ad.domain_len == 1u && ad.domain[0] == 0x00u && ad.dap_len == 0u);
    CHECK_EQ_U(urdos_install_access_of(EA, sizeof(EA), true, &EA[26], 7u, &ad), URDOS_INSTALL_PARAMS_OK);
    CHECK(ad.domain_len == 1u && ad.domain[0] == 0xFFu);
    CHECK_EQ_U(urdos_install_access_of(EA, sizeof(EA), true, NULL, 0u, &ad), URDOS_INSTALL_PARAMS_ABSENT);
    CHECK_EQ_U(urdos_install_access_of(EA, sizeof(EA), false, &EA[26], 7u, &ad), URDOS_INSTALL_PARAMS_ABSENT);
    /* urdos_install_access_domain: no instance (the runtime makes none), no access; no card, a file system AID of a length without octets. */
    {
        urdos_access_domain dom;

        CHECK(!urdos_install_access_domain(&card, 0u, 1u, NULL, 0u, &dom) && dom.len == 0u);
        CHECK(!urdos_install_access_domain(NULL, 0u, 1u, NULL, 0u, &dom));
        CHECK(!urdos_install_access_domain(&card, 0u, 1u, NULL, 5u, &dom));
    }
    /* Nothing, one octet, a cut header, an over-claiming length, at every cut of the field. */
    CHECK_EQ_U(urdos_install_toolkit_of(NULL, 0u, &tk), URDOS_INSTALL_PARAMS_ABSENT);
    CHECK_EQ_U(urdos_install_toolkit_of(EA, 1u, &tk), URDOS_INSTALL_PARAMS_MALFORMED);
    CHECK_EQ_U(urdos_install_system_member(EA, 2u, 0x80u, &v, &n), URDOS_INSTALL_PARAMS_MALFORMED);
    for (cut = 2u; cut < 17u; cut++) {
        uint8_t field[17];

        memcpy(field, EA, sizeof(field));
        field[1] = (uint8_t)(cut - 2u);
        /* From 14 octets on the field is whole (the services' octet may be left out). */
        CHECK((urdos_install_toolkit_of(field, cut, &tk) == URDOS_INSTALL_PARAMS_OK) == (cut - 2u >= 14u));
    }
    {
        uint8_t over[] = { 0x80u, 0x09u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };

        CHECK_EQ_U(urdos_install_toolkit_of(over, sizeof(over), &tk), URDOS_INSTALL_PARAMS_MALFORMED);
        /* The MSL's length past the field, the TARs' past it, TARs not a multiple of 3. */
        over[1] = 0x07u;
        over[7] = 0x05u;
        CHECK_EQ_U(urdos_install_toolkit_of(over, sizeof(over), &tk), URDOS_INSTALL_PARAMS_MALFORMED);
        over[7] = 0x00u;
        over[8] = 0x01u;
        CHECK_EQ_U(urdos_install_toolkit_of(over, sizeof(over), &tk), URDOS_INSTALL_PARAMS_MALFORMED);
    }
    /* The access field: an AID of 1 to 4 octets, a domain of no length, a DAP past the end; an ADP the card does not take. */
    {
        static const uint8_t bad[][6] = { { 0x01u, 0xA0u, 0x01u, 0x00u, 0x00u, 0x00u }, { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u },
                                          { 0x00u, 0x01u, 0x00u, 0x05u, 0x00u, 0x00u } };
        static const uint8_t adp01[] = { 0x00u, 0x01u, 0x01u, 0x00u };
        unsigned b;

        for (b = 0u; b < 3u; b++) {
            at = 0u;
            CHECK_EQ_U(urdos_install_access_next(bad[b], (b == 2u) ? 4u : 6u, &at, &ad), URDOS_INSTALL_PARAMS_MALFORMED);
        }
        at = 0u;
        CHECK_EQ_U(urdos_install_access_next(adp01, sizeof(adp01), &at, &ad), URDOS_INSTALL_PARAMS_REFUSED);
        at = 0u;
        CHECK_EQ_U(urdos_install_access_next(NULL, 0u, &at, &ad), URDOS_INSTALL_PARAMS_ABSENT);
    }
    /* The toolkit refusals of clause 8.2.1.3.2.3, one by one, against the field that passes. */
    {
        static const struct {
            uint8_t at;
            uint8_t value;
        } REFUSE[] = { { 2u, 0x00u }, { 3u, 0x09u }, { 10u, 0x08u }, { 16u, 0x09u }, { 7u, 0x80u }, { 9u, 0x01u } };
        size_t r;

        for (r = 0u; r < sizeof(REFUSE) / sizeof(REFUSE[0]); r++) {
            uint8_t f[17];

            memcpy(f, EA, sizeof(f));
            f[REFUSE[r].at] = REFUSE[r].value;
            CHECK_EQ_U(urdos_install_toolkit_of(f, sizeof(f), &tk), URDOS_INSTALL_PARAMS_REFUSED);
        }
    }
    /* CIC v2.1 Table 3-5 (page 29), each row and the RFU bits: (policy, AM, ISD, ancestor, same hierarchy). */
    for (policy = 0u; policy < 256u; policy++) {
        unsigned w;

        for (w = 0u; w < 32u; w++) {
            bool am = (w & 1u) != 0u, isd = (w & 2u) != 0u, anc = (w & 4u) != 0u, same = (w & 8u) != 0u, dm = (w & 16u) != 0u;
            bool b8 = (policy & 0x80u) != 0u, b7 = (policy & 0x40u) != 0u, b6 = (policy & 0x20u) != 0u, b5 = (policy & 0x10u) != 0u;
            /* The b4 row, Delegated Management under an AM ancestor, beside every other. */
            bool b4 = (policy & 0x08u) != 0u && dm;
            bool want = ((b8 && b7 && b6 && b5) ? am
                                                : (!b5 && ((b8 && !b7 && anc && am) || (b8 && b7 && same && am) || (b6 && isd)))) || b4;

            CHECK(urdos_sd_policy_accepts((uint8_t)policy, am, isd, anc, same, dm) == want);
        }
    }
    CHECK(!urdos_sd_policy_accepts(0x00u, true, true, true, true, true));
    /* Privileges of one octet: an applet's second and third are "no" (Table 6-2), a domain's Trusted Path. */
    {
        uint8_t pr[3];

        urdos_privileges_extend(URDOS_PRIV_KIND_APPLICATION, 0x02u, pr);
        CHECK(pr[0] == 0x02u && pr[1] == 0x00u && pr[2] == 0x00u);
        urdos_privileges_extend(URDOS_PRIV_KIND_SSD, 0x80u, pr);
        CHECK(pr[0] == 0x80u && pr[1] == 0x80u && pr[2] == 0x00u);
    }
    CHECK(urdos_sd_policy_accepts(0x20u, false, true, false, false, false));
}

/* ---- INSTALL [for install] of a supplementary domain ---- */

static void test_install_domain(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM, false);
    static const uint8_t P80[] = { 0x80u };
    static const uint8_t C9_POLICY[] = { 0xC9u, 0x0Au, 0x82u, 0x01u, 0x20u, 0x83u, 0x01u, 0x20u, 0x81u, 0x02u, 0x03u, 0x00u };
    static const uint8_t C9_EMPTY[] = { 0xC9u, 0x00u };
    urdos_sd_install_params kept;
    urdos_sd sd;
    uint8_t x;

    card_with(TEST_ON_SLICE_PAGE);
    /* One octet of privileges, made a supplementary domain's three (Table 6-2: Trusted Path), INSTALLED, associated with the MNO-SD. */
    CHECK(done_00(install_sd(&mno, 0x04u, NEW_X, sizeof(NEW_X), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY))));
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd));
    CHECK(sd.privileges[0] == 0x80u && sd.privileges[1] == 0x80u && sd.privileges[2] == 0x00u);
    CHECK_EQ_U(sd.life_cycle, 0x03u);
    CHECK_EQ_U(sd.associated, MNO);
    x = index_of(NEW_X, sizeof(NEW_X));
    CHECK(urdos_sd_install_params_read(card.fs, x, false, &kept) && kept.kept && !kept.explicit_personalization && kept.accept_deletion == 0x00u);
    CHECK(urdos_sd_install_auto_personalized(card.fs, x));
    CHECK(!urdos_sd_install_auto_personalized(card.fs, SSD_SELECTABLE));
    /* An INSTALLED domain is not selectable (GPCS v2.4 Table 11-5). */
    CHECK(!urdos_domain_usable(&card, x, false));
    /* The same AID again: '6985' (CIC v2.1 clause 5.8.4.3). */
    CHECK_EQ_U(install_sd(&mno, 0x04u, NEW_X, sizeof(NEW_X), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6985u);
    /* [for install and make selectable] with policies and an SCP; three octets kept as given; by the domain with AM, associated with it. */
    CHECK(done_00(install_sd(&am, 0x0Cu, NEW_Y, sizeof(NEW_Y), (const uint8_t[]){ 0x80u, 0x80u, 0x00u }, 3u, C9_POLICY, sizeof(C9_POLICY))));
    CHECK(sd_of(NEW_Y, sizeof(NEW_Y), &sd) && sd.life_cycle == 0x07u && sd.associated == SSD_AM);
    CHECK(urdos_sd_install_params_read(card.fs, index_of(NEW_Y, sizeof(NEW_Y)), false, &kept) && kept.accept_extradition[0] == 0x20u &&
          kept.accept_extradition[1] == 0x20u && kept.accept_deletion == 0x20u && kept.scp_count == 1u && kept.scp[0][0] == 0x03u);
    CHECK(urdos_domain_usable(&card, index_of(NEW_Y, sizeof(NEW_Y)), false));
    test_work_begins();
    CHECK_EQ_U(urdos_sd_remove(card.fs, index_of(NEW_Y, sizeof(NEW_Y))), URDOS_FS_OK);
    test_work_ends();
    /* SCP82 '82' with DTLS 1.2 beside SCP80, as PE-SecurityDomain-MNO-SD-12's '8102800081028204' (GP Amendment M v1.0 Table 3-2). */
    CHECK(done_00(install_sd(&mno, 0x04u, NEW_Y, sizeof(NEW_Y), P80, 1u,
                             (const uint8_t[]){ 0xC9u, 0x08u, 0x81u, 0x02u, 0x80u, 0x00u, 0x81u, 0x02u, 0x82u, 0x04u }, 10u)));
    CHECK(urdos_sd_install_params_read(card.fs, index_of(NEW_Y, sizeof(NEW_Y)), false, &kept) && kept.scp_count == 2u && kept.scp[1][0] == 0x82u &&
          kept.scp[1][1] == 0x04u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_remove(card.fs, index_of(NEW_Y, sizeof(NEW_Y))), URDOS_FS_OK);
    test_work_ends();

    /* Each refusal, with nothing made. */
    {
        static const struct {
            const char *what;
            uint8_t p1;
            const uint8_t *aid;
            uint8_t aid_len;
            uint8_t priv[3];
            uint8_t priv_len;
            uint8_t params[24];
            uint8_t params_len;
            unsigned sw;
        } R[] = {
            { "the ISD-R's AID", 0x04u, ISD_R, sizeof(ISD_R), { 0x80u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6985u },
            { "the MNO-SD's AID", 0x04u, MNO_SD, sizeof(MNO_SD), { 0x80u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6985u },
            { "no Security Domain privilege", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x00u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Card Lock (SGP.02 Table 233 black)", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x90u, 0x80u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Final Application", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u, 0x82u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            /* Delegated Management is supported; with Authorized Management it is exclusive (GPCS v2.4 clause 6.6.2). */
            { "Delegated Management with Authorized Management", 0x04u, NEW_Z, sizeof(NEW_Z), { 0xA0u, 0xC0u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "no Trusted Path (Table 3-2 M)", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u, 0x00u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "an RFU privilege", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u, 0x80u, 0x01u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "CVM Management, the MNO-SD's (unique)", 0x0Cu, NEW_Z, sizeof(NEW_Z), { 0x82u, 0x80u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6985u },
            { "Card Reset in [for install] alone", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x84u, 0x80u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "'C9' not BER-TLV", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x02u, 0x82u, 0x05u }, 4u, 0x6A80u },
            { "'C9' '86' CASD capability", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x86u, 0x02u, 0x00u, 0x00u }, 6u, 0x6A80u },
            { "'C9' '82' an RFU bit", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x03u, 0x82u, 0x01u, 0x21u }, 5u, 0x6A80u },
            { "'C9' '82' of three octets", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x05u, 0x82u, 0x03u, 0x20u, 0x20u, 0x20u }, 7u, 0x6A80u },
            { "'C9' '83' twice", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x06u, 0x83u, 0x01u, 0x20u, 0x83u, 0x01u, 0x20u }, 8u, 0x6A80u },
            { "'C9' '84' with a value", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x03u, 0x84u, 0x01u, 0x00u }, 5u, 0x6A80u },
            { "'C9' '81' SCP02", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x02u, 0x55u }, 6u, 0x6A80u },
            /* SCP81 '81' with TLS 1.0 alone (DEPRECATED, not URDOS_SCP81_I_SUPPORTED) and with no "i". */
            { "'C9' '81' SCP81 TLS 1.0", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x81u, 0x01u }, 6u, 0x6A80u },
            { "'C9' '81' SCP81 no i", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x81u, 0x00u }, 6u, 0x6A80u },
            /* SCP82 '82' with DTLS 1.3 (not built), with both versions, and with no "i" (GP Amendment M v1.0 Table 3-2). */
            { "'C9' '81' SCP82 DTLS 1.3", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x82u, 0x08u }, 6u, 0x6A80u },
            { "'C9' '81' SCP82 DTLS 1.2 and 1.3", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x82u, 0x0Cu }, 6u, 0x6A80u },
            { "'C9' '81' SCP82 no i", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x82u, 0x00u }, 6u, 0x6A80u },
            /* SCP03D-01: pseudo-random '10' is taken now; R-ENCRYPTION without R-MAC is no "i" of Table 5-1. */
            { "'C9' '81' SCP03 R-ENCRYPTION without R-MAC", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x04u, 0x81u, 0x02u, 0x03u, 0x40u }, 6u, 0x6A80u },
            { "'C8' for a domain (page 197)", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x04u, 0xC8u, 0x02u, 0x01u, 0x00u }, 8u, 0x6A80u },
            { "'C8' of three octets", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x05u, 0xC8u, 0x03u, 0x01u, 0x00u, 0x00u }, 9u, 0x6A80u },
            { "'CB' Global Service", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x04u, 0xCBu, 0x02u, 0x01u, 0x00u }, 8u, 0x6A80u },
            { "'CF' in [for install] alone", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x03u, 0xCFu, 0x01u, 0x41u }, 7u, 0x6A80u },
            { "'CF' contactless", 0x0Cu, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x03u, 0xCFu, 0x01u, 0x81u }, 7u, 0x6A80u },
            { "'CF' channel 20", 0x0Cu, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x03u, 0xCFu, 0x01u, 0x54u }, 7u, 0x6A80u },
            { "'CF' RFU bit", 0x0Cu, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x03u, 0xCFu, 0x01u, 0x60u }, 7u, 0x6A80u },
            { "'EF' twice", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x00u, 0xEFu, 0x00u }, 6u, 0x6A80u },
            { "'83' CGM of two octets above 32767", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x04u, 0x83u, 0x02u, 0x80u, 0x00u }, 8u, 0x6A80u },
            { "'83' CGM above the card's room", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x06u, 0x83u, 0x04u, 0x7Fu, 0x00u, 0x00u, 0x00u }, 10u, 0x6A84u },
            { "a TAR of the issuer domain", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xEAu, 0x0Du, 0x80u, 0x0Bu, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x03u, 0xB2u, 0x01u, 0x00u, 0x00u }, 15u, 0x6A80u },
            { "a TAR of an RFM instance", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xEAu, 0x0Du, 0x80u, 0x0Bu, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x03u, 0xB0u, 0x01u, 0x20u, 0x00u }, 15u, 0x6A80u },
            { "'B6' '5F20' of 17 octets", 0x04u, NEW_Z, sizeof(NEW_Z), { 0x80u }, 1u, { 0xB6u, 0x14u, 0x5Fu, 0x20u, 0x11u }, 5u, 0x6A80u },
        };
        size_t r;

        for (r = 0u; r < sizeof(R) / sizeof(R[0]); r++) {
            unsigned sw = install_sd(&mno, R[r].p1, R[r].aid, R[r].aid_len, R[r].priv, R[r].priv_len, R[r].params, R[r].params_len);

            if (sw != R[r].sw) {
                printf("  sd install, %s: '%04X', expected '%04X'\n", R[r].what, sw, R[r].sw);
            }
            CHECK_EQ_U(sw, R[r].sw);
            CHECK_EQ_U(index_of(NEW_Z, sizeof(NEW_Z)), 0xFFu);
        }
    }
    /* The grantor's rules (UICC Configuration v2.0 clause 3.1.1): the domain with AM grants neither AM nor Global Delete. */
    CHECK_EQ_U(install_sd(&am, 0x04u, NEW_Z, sizeof(NEW_Z), (const uint8_t[]){ 0x80u, 0xC0u, 0x00u }, 3u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6A80u);
    CHECK_EQ_U(install_sd(&am, 0x04u, NEW_Z, sizeof(NEW_Z), (const uint8_t[]){ 0x80u, 0x90u, 0x00u }, 3u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6A80u);
    /* The MNO-SD grants both (it holds Global Delete). */
    CHECK(done_00(install_sd(&mno, 0x04u, NEW_Z, sizeof(NEW_Z), (const uint8_t[]){ 0x80u, 0xD0u, 0x00u }, 3u, C9_EMPTY, sizeof(C9_EMPTY))));
    test_work_begins();
    CHECK_EQ_U(urdos_sd_remove(card.fs, index_of(NEW_Z, sizeof(NEW_Z))), URDOS_FS_OK);
    test_work_ends();
    /* The domain performing it: without AM, not PERSONALIZED, on another domain's keys, not authenticated; the ISD-A. */
    {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP03, SSD_SELECTABLE, false);

        CHECK_EQ_U(install_sd(&c, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6985u);
        c = am;
        c.key_domain = MNO;
        CHECK_EQ_U(install_sd(&c, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6982u);
        c = am;
        c.level = 0u;
        CHECK_EQ_U(install_sd(&c, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6982u);
        c = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);
        CHECK_EQ_U(install_sd(&c, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6985u);
        test_work_begins();
        CHECK(urdos_sd_life_cycle_write(card.fs, SSD_AM, 0x07u));
        test_work_ends();
        CHECK_EQ_U(install_sd(&am, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6985u);
        test_work_begins();
        CHECK(urdos_sd_life_cycle_write(card.fs, SSD_AM, URDOS_SD_PERSONALIZED));
        test_work_ends();
        CHECK_EQ_U(index_of(NEW_Z, sizeof(NEW_Z)), 0xFFu);
    }
    /* The fields of Table 11-43 at their bounds: nothing, one octet, cut, over-claiming, a token, P2, P1 b8. */
    {
        uint8_t d[64];
        size_t len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY,
                                      sizeof(C9_EMPTY), 0u);
        size_t cut;

        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, NULL, 0u), 0x6A80u);
        for (cut = 1u; cut < len; cut++) {
            CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, cut), 0x6A80u);
        }
        d[len] = 0x00u;
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len + 1u), 0x6A80u);
        d[1u + sizeof(SD_ELF) + 1u + sizeof(SD_MODULE)] = 0x20u;
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A80u);
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_Z, sizeof(NEW_Z), (const uint8_t[]){ 0x80u, 0x80u }, 2u,
                               C9_EMPTY, sizeof(C9_EMPTY), 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A80u);
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, 1u, 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A80u);
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY), 4u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A80u);
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_ELF, sizeof(SD_ELF), NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY), 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A88u);
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_Z, sizeof(NEW_Z), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY), 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x01u, d, len), 0x6A86u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x03u, d, len), 0x6A86u);
        /* P1 b8 is a part of a chain, kept ('90 00', nothing done); a P1 of no role ends it. */
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x84u, 0x00u, d, len), 0x9000u);
        CHECK_EQ_U(answer_len, 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x0Eu, 0x00u, d, len), 0x6A86u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x8Eu, 0x00u, d, len), 0x6A86u);
        CHECK_EQ_U(index_of(NEW_Z, sizeof(NEW_Z)), 0xFFu);
        /* Without 'C9' a domain has the defaults, with a TAR of its own its receiver's. */
        {
            static const uint8_t EA_TAR[] = { 0xEAu, 0x0Du, 0x80u, 0x0Bu, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x03u, 0xF0u, 0x47u, 0x32u, 0x00u };

            CHECK(done_00(install_sd(&mno, 0x04u, NEW_Z, sizeof(NEW_Z), P80, 1u, EA_TAR, sizeof(EA_TAR))));
            CHECK(sd_of(NEW_Z, sizeof(NEW_Z), &sd) && sd.tar_count == 1u && sd.tars[0][0] == 0xF0u && sd.tars[0][2] == 0x32u);
            /* Its TAR is taken now. */
            CHECK_EQ_U(install_sd(&mno, 0x04u, NEW_X + 0u, 6u, P80, 1u, EA_TAR, sizeof(EA_TAR)), 0x6A80u);
        }
    }
    /* No room: domains until the file system has none, then '6A84', nothing half made. */
    {
        uint8_t aid[7];
        unsigned made = 0u;
        unsigned sw = 0x9000u;

        memcpy(aid, NEW_Z, sizeof(aid));
        while (made < URDOS_SD_MAX && sw == 0x9000u) {
            aid[6] = (uint8_t)(0x61u + made);
            sw = install_sd(&mno, 0x04u, aid, sizeof(aid), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY));
            made += sw == 0x9000u;
        }
        CHECK_EQ_U(sw, 0x6A84u);
        CHECK(made >= 1u);
        CHECK_EQ_U(index_of(aid, sizeof(aid)), 0xFFu);
        /* Each domain made with its counters' object, and none left by the refusal (GPCS v2.4 Table 11-55, '6A84'). */
        CHECK(domains_with_counters());
        /*
         * Exactly two object entries free, the record's and its counters', none for the parameters: '6A84' before
         * anything is written (core/src/sd_install.c), never a record left for a doomed transaction ('6581').
         */
        {
            urdos_object_info info;
            static const uint8_t one = 0u;
            unsigned free_entries = 0u;
            unsigned f;
            uint8_t first[7];

            memcpy(first, NEW_Z, sizeof(first));
            first[6] = 0x61u;
            test_work_begins();
            CHECK_EQ_U(urdos_sd_remove(card.fs, index_of(first, sizeof(first))), URDOS_FS_OK);
            while (free_entries < 64u && urdos_sd_objects_room(card.fs, (uint8_t)(free_entries + 1u), 0u)) {
                free_entries++;
            }
            memset(&info, 0, sizeof(info));
            info.kind = URDOS_OBJECT_SD_KEY;
            info.owner = urdos_fs_mf(card.fs);
            info.size = 1u;
            for (f = 0u; free_entries > 2u && f < free_entries - 2u; f++) {
                info.variant = (uint8_t)(0xE0u + f);
                CHECK_EQ_U(urdos_fs_object_create(card.fs, &info, &one), URDOS_FS_OK);
            }
            test_work_ends();
            CHECK(free_entries >= 3u);
            CHECK(urdos_sd_objects_room(card.fs, 2u, 0u) && !urdos_sd_objects_room(card.fs, 3u, 0u));
            CHECK_EQ_U(install_sd(&mno, 0x04u, first, sizeof(first), P80, 1u, C9_EMPTY, sizeof(C9_EMPTY)), 0x6A84u);
            CHECK_EQ_U(index_of(first, sizeof(first)), 0xFFu);
            CHECK(domains_with_counters());
            CHECK(urdos_sd_objects_room(card.fs, 2u, 0u));
        }
    }
}

/* ---- make selectable, extradition, registry update, personalization ---- */

static void test_install_roles(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM, false);
    static const uint8_t P80[] = { 0x80u };
    static const uint8_t C9_ISD[] = { 0xC9u, 0x06u, 0x82u, 0x01u, 0x20u, 0x87u, 0x01u, 0x20u };
    static const uint8_t EF_CF[] = { 0xEFu, 0x03u, 0xCFu, 0x01u, 0x41u };
    urdos_sd_install_params kept;
    urdos_sd sd;
    uint8_t x;
    uint8_t y;
    uint8_t target = 0xFFu;

    card_with(TEST_ON_SLICE_SECTOR);
    CHECK(done_00(install_sd(&mno, 0x04u, NEW_X, sizeof(NEW_X), P80, 1u, (const uint8_t[]){ 0xC9u, 0x00u }, 2u)));
    x = index_of(NEW_X, sizeof(NEW_X));
    /* [for make selectable]: Table 11-44's empty fields, its 'EF' with 'CF' alone, Card Reset taken from the ISD. */
    CHECK_EQ_U(make_selectable(&mno, NEW_Y, sizeof(NEW_Y), 0x00u, NULL, 0u), 0x6A88u);
    CHECK_EQ_U(make_selectable(&mno, MNO_SD, sizeof(MNO_SD), 0x00u, NULL, 0u), 0x6985u);
    CHECK_EQ_U(make_selectable(&mno, NEW_X, sizeof(NEW_X), 0x00u, (const uint8_t[]){ 0xEFu, 0x04u, 0xC8u, 0x02u, 0x01u, 0x00u }, 6u), 0x6A80u);
    CHECK_EQ_U(make_selectable(&am, NEW_X, sizeof(NEW_X), 0x00u, NULL, 0u), 0x6985u);
    {
        uint8_t d[32];
        size_t at = 0u;

        d[at++] = 0x01u;
        d[at++] = 0xAAu;
        d[at++] = 0x00u;
        at = put_lv(d, at, NEW_X, sizeof(NEW_X));
        at = put_lv(d, at, P80, 1u);
        d[at++] = 0x00u;
        d[at++] = 0x00u;
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x08u, 0x00u, d, at), 0x6A80u);
    }
    CHECK(done_00(make_selectable(&mno, NEW_X, sizeof(NEW_X), 0x04u, EF_CF, sizeof(EF_CF))));
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.life_cycle == 0x07u && (sd.privileges[0] & 0x04u) != 0u);
    CHECK(urdos_sd_install_params_read(card.fs, x, false, &kept) && kept.implicit_count == 1u && kept.implicit[0] == 0x41u);
    CHECK_EQ_U(make_selectable(&mno, NEW_X, sizeof(NEW_X), 0x00u, NULL, 0u), 0x6985u);
    /* Card Reset is the new domain's now: a second taker is '6985'; a second 'CF' on the same channel too. */
    CHECK_EQ_U(install_sd(&mno, 0x0Cu, NEW_Y, sizeof(NEW_Y), (const uint8_t[]){ 0x84u, 0x80u, 0x00u }, 3u, (const uint8_t[]){ 0xC9u, 0x00u }, 2u), 0x6985u);
    CHECK_EQ_U(install_sd(&mno, 0x0Cu, NEW_Y, sizeof(NEW_Y), P80, 1u, (const uint8_t[]){ 0xC9u, 0x00u, 0xEFu, 0x03u, 0xCFu, 0x01u, 0x41u }, 7u),
               0x6985u);
    /* [for extradition]: Y accepts extraditions from the ISD ('82' '20') and releases to it ('87' '20'). */
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_Y, sizeof(NEW_Y), P80, 1u, C9_ISD, sizeof(C9_ISD))));
    y = index_of(NEW_Y, sizeof(NEW_Y));
    /* Not PERSONALIZED: '6985'. */
    CHECK_EQ_U(extradite(&mno, NEW_Y, sizeof(NEW_Y), NEW_X, sizeof(NEW_X)), 0x6985u);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, y, URDOS_SD_PERSONALIZED));
    test_work_ends();
    CHECK(done_00(extradite(&mno, NEW_Y, sizeof(NEW_Y), NEW_X, sizeof(NEW_X))));
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.associated == y);
    CHECK(urdos_sd_is_ancestor(card.fs, y, x) && urdos_sd_is_ancestor(card.fs, MNO, x) && urdos_sd_root_of(card.fs, x) == MNO);
    /* A cycle: Y below X. */
    CHECK_EQ_U(extradite(&mno, NEW_X, sizeof(NEW_X), NEW_Y, sizeof(NEW_Y)), 0x6985u);
    /* The domain with AM (a root of its own, policy '00') accepts nothing from the MNO-SD; nor is it a target that is not there. */
    CHECK_EQ_U(extradite(&mno, MNO_SD, 7u, NEW_X, sizeof(NEW_X)), 0x6A88u);
    CHECK_EQ_U(extradite(&mno, NEW_X, sizeof(NEW_X), NEW_Z, sizeof(NEW_Z)), 0x6A88u);
    {
        uint8_t ssd_am[8];

        memcpy(ssd_am, MNO_SD, sizeof(ssd_am));
        ssd_am[7] = SSD_AM;
        CHECK_EQ_U(extradite(&mno, ssd_am, sizeof(ssd_am), NEW_X, sizeof(NEW_X)), 0x6985u);
        /* The domain with AM moved by another than the ISD: '6985'; the MNO-SD itself: '6985'. */
        CHECK_EQ_U(extradite(&am, NEW_Y, sizeof(NEW_Y), ssd_am, sizeof(ssd_am)), 0x6985u);
        CHECK_EQ_U(extradite(&mno, NEW_Y, sizeof(NEW_Y), MNO_SD, sizeof(MNO_SD)), 0x6985u);
    }
    /* Back to the MNO-SD (its '82' is the ISD's '00', but it triggers it): Y releases it ('87' '20'). */
    CHECK(done_00(extradite(&mno, MNO_SD, sizeof(MNO_SD), NEW_X, sizeof(NEW_X))));
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.associated == MNO);
    /* To itself: a root (CIC v2.1 clause 3.3.3). */
    CHECK(done_00(extradite(&mno, NEW_X, sizeof(NEW_X), NEW_X, sizeof(NEW_X))));
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.associated == x && urdos_sd_root_of(card.fs, x) == x);
    /* [for registry update]: 'D9' and privileges refused; the OPEN's by the ISD alone; 'CF' appended; all or nothing. */
    CHECK_EQ_U(registry_update(&mno, NULL, 0u, NEW_Y, sizeof(NEW_Y), NULL, 0u, (const uint8_t[]){ 0xEFu, 0x03u, 0xD9u, 0x01u, 0x01u }, 5u), 0x6A80u);
    CHECK_EQ_U(registry_update(&mno, NULL, 0u, NEW_Y, sizeof(NEW_Y), P80, 1u, NULL, 0u), 0x6A80u);
    CHECK(done_00(registry_update(&mno, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u)));
    CHECK_EQ_U(registry_update(&am, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u), 0x6985u);
    CHECK_EQ_U(registry_update(&mno, NULL, 0u, NEW_Z, sizeof(NEW_Z), NULL, 0u, NULL, 0u), 0x6A88u);
    CHECK(done_00(registry_update(&mno, NULL, 0u, NEW_Y, sizeof(NEW_Y), NULL, 0u, (const uint8_t[]){ 0xEFu, 0x03u, 0xCFu, 0x01u, 0x42u }, 5u)));
    CHECK(urdos_sd_install_params_read(card.fs, y, false, &kept) && kept.implicit_count == 1u && kept.implicit[0] == 0x42u);
    /* An extradition the rules refuse, with a 'CF': nothing at all changes ("all succeed or no update"). */
    CHECK_EQ_U(registry_update(&mno, NEW_X, sizeof(NEW_X), NEW_Y, sizeof(NEW_Y), NULL, 0u, (const uint8_t[]){ 0xEFu, 0x03u, 0xCFu, 0x01u, 0x43u }, 5u),
               0x6985u);
    CHECK(urdos_sd_install_params_read(card.fs, y, false, &kept) && kept.implicit_count == 1u);
    /* A CGM to a domain installed without one: '6985' (D7). */
    CHECK_EQ_U(registry_update(&mno, NULL, 0u, NEW_Y, sizeof(NEW_Y), NULL, 0u, (const uint8_t[]){ 0xEFu, 0x04u, 0x83u, 0x02u, 0x01u, 0x00u }, 6u),
               0x6985u);
    /* A domain cannot update its own (CIC v2.1 clause 5.8.9). */
    {
        urdos_sd_call yc = call_of(URDOS_SD_BY_SCP03, y, false);

        CHECK_EQ_U(registry_update(&yc, NULL, 0u, NEW_Y, sizeof(NEW_Y), NULL, 0u, NULL, 0u), 0x6985u);
    }
    /* [for personalization] of a domain not PERSONALIZED and associated with the receiver: the session begins, any INSTALL ends it. */
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, y, 0x07u));
    test_work_ends();
    CHECK(done_00(personalize(&mno, NEW_Y, sizeof(NEW_Y))));
    CHECK(urdos_sd_personalization_target(&card, (uint8_t)URDOS_SD_BY_SCP80, card.channel, MNO, false, &target) && target == y);
    CHECK(!urdos_sd_personalization_target(&card, (uint8_t)URDOS_SD_BY_SCP03, card.channel, MNO, false, &target));
    CHECK(done_00(registry_update(&mno, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u)));
    CHECK(!urdos_sd_personalization_target(&card, (uint8_t)URDOS_SD_BY_SCP80, card.channel, MNO, false, &target));
    CHECK_EQ_U(personalize(&am, NEW_Y, sizeof(NEW_Y)), 0x6985u);
    CHECK_EQ_U(personalize(&mno, NEW_Z, sizeof(NEW_Z)), 0x6A88u);
    CHECK_EQ_U(personalize(&mno, MNO_SD, sizeof(MNO_SD)), 0x6985u);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, y, URDOS_SD_PERSONALIZED));
    test_work_ends();
    CHECK_EQ_U(personalize(&mno, NEW_Y, sizeof(NEW_Y)), 0x6985u);
    {
        urdos_sd_call sel = call_of(URDOS_SD_BY_SCP03, SSD_SELECTABLE, false);
        uint8_t d[16] = { 0x00u, 0x00u, 0x07u };

        /* Without Trusted Path (domain 1 is '80 00 00'): '6985'; a field of Table 11-47 not as it is: '6A80'. */
        CHECK_EQ_U(personalize(&sel, NEW_Y, sizeof(NEW_Y)), 0x6985u);
        memcpy(&d[3], NEW_Y, sizeof(NEW_Y));
        d[10] = 0x00u;
        d[11] = 0x01u;
        d[12] = 0x00u;
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x20u, 0x00u, d, 13u), 0x6A80u);
    }
}

/* ---- an applet's INSTALL up to the runtime, and TS 103 481 v16.6's cases stage 1 runs ---- */

/* AID1 of the cases: the Executable Module of a converter-made package loaded into the profile (its first module). */
static bool module_loaded(uint8_t *elf, uint8_t *elf_len, uint8_t *module, uint8_t *module_len)
{
    urdos_load_file_record e;
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);

    if (!entry_of(0u, PKG_OBJECTS, &e) && load_package(&mno, PKG_OBJECTS) != 0x9000u) {
        return false;
    }
    if (!entry_of(0u, PKG_OBJECTS, &e) || e.modules == 0u || !urdos_applet_rt_load_file_module(package_area(0u), &e, 0u, module, module_len)) {
        return false;
    }
    memcpy(elf, e.aid, e.aid_len);
    *elf_len = e.aid_len;
    return true;
}

/* INSTALL [for install] of the module as AID1 with `params`, as the cases' command sessions send it to the ISD's receiver. */
static unsigned install_aid1(uint8_t p1, const uint8_t *priv, size_t priv_len, const uint8_t *params, size_t params_len)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t d[255];
    size_t len;

    if (!module_loaded(elf, &elf_len, module, &module_len)) {
        CHECK(false);
        return 0u;
    }
    len = for_install_data(d, elf, elf_len, module, module_len, module, module_len, priv, priv_len, params, params_len, 0u);
    return command(urdos_sd_install, &mno, 0xE6u, p1, 0x00u, d, len);
}

/* DELETE [card content] of AID1 by the MNO-SD over SCP80. */
static unsigned delete_aid1(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;

    if (!module_loaded(elf, &elf_len, module, &module_len)) {
        CHECK(false);
        return 0u;
    }
    return delete_aid(&mno, 0x00u, module, module_len);
}

/* Step 2 of the refusals: SELECT AID1 on the UICC-Terminal interface finds nothing ('6A 82'). */
static void aid1_not_selectable(void)
{
    urdos_command cmd;
    urdos_response resp;
    bool domain = true;
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;

    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    memset(&cmd, 0, sizeof(cmd));
    cmd.ins = 0xA4u;
    cmd.p1 = 0x04u;
    cmd.data = module;
    cmd.data_len = module_len;
    resp.buf = answer;
    resp.len = 0u;
    CHECK_EQ_U(urdos_domain_select(&card, &cmd, &resp, &domain), 0x6A82u);
    CHECK(!domain);
}

/* The 'EA' of a case as its page prints it, tag and length included. */
static void refused_case(const char *name, const uint8_t *params, size_t params_len)
{
    unsigned sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, params, params_len);

    if (sw != 0x6A80u) {
        printf("  TS 103 481 %s: step 1 '%04X', expected '6A80'\n", name, sw);
    }
    CHECK_EQ_U(sw, 0x6A80u);
    aid1_not_selectable();
}

/* 6.5.3.1.1 (page 80): INSTALL [for load] with Load File AID1 to the ISD: '90 00' and the single '00'. */
static void case_6_5_3_1_1(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t d[32];
    uint8_t aid_len;

    card_with(TEST_ON_SLICE_PAGE);
    aid_len = package_aid(PKG_FWLIB, aid);
    d[0] = aid_len;
    memcpy(&d[1], aid, aid_len);
    memset(&d[1u + aid_len], 0, 4u);
    CHECK(done_00(command(urdos_sd_install, &mno, 0xE6u, 0x02u, 0x00u, d, 1u + aid_len + 4u)));
    urdos_sd_load_clear(&card);
}

/* 6.5.3.2.9 (page 86): 'EA 0A 80 08 01 09 10 00 00 00 00 00', nine timers. */
static void case_6_5_3_2_9(void)
{
    static const uint8_t P[] = { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };

    card_with(TEST_ON_SLICE_PAGE);
    refused_case("6.5.3.2.9", P, sizeof(P));
}

/* 6.5.3.2.11 (page 87): 'EA 0A 80 08 01 00 10 00 08 00 00 00', eight channels. */
static void case_6_5_3_2_11(void)
{
    static const uint8_t P[] = { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u };

    card_with(TEST_ON_SLICE_PAGE);
    refused_case("6.5.3.2.11", P, sizeof(P));
}

/* 6.5.3.2.12 (page 87): 'EA 0A 80 08 01 00 10 00 00 00 00 09', nine services. */
static void case_6_5_3_2_12(void)
{
    static const uint8_t P[] = { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x09u };

    card_with(TEST_ON_SLICE_PAGE);
    refused_case("6.5.3.2.12", P, sizeof(P));
}

/* 6.5.3.2.14 (page 88): 'EA 0E 80 0C 01 00 10 02 01 01 03 80 00 00 00 00', item identifier '80' (128). */
static void case_6_5_3_2_14(void)
{
    static const uint8_t P[] = { 0xEAu, 0x0Eu, 0x80u, 0x0Cu, 0x01u, 0x00u, 0x10u, 0x02u, 0x01u, 0x01u, 0x03u, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u };

    card_with(TEST_ON_SLICE_PAGE);
    refused_case("6.5.3.2.14", P, sizeof(P));
}

/* 6.5.3.2.24 (page 94): 'EA 10 80 08 01 00 10 00 00 00 00 00 81 04 00 01 01 00', Access Domain Parameter '01'. */
static void case_6_5_3_2_24(void)
{
    static const uint8_t P[] = { 0xEAu, 0x10u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                 0x81u, 0x04u, 0x00u, 0x01u, 0x01u, 0x00u };

    card_with(TEST_ON_SLICE_PAGE);
    refused_case("6.5.3.2.24", P, sizeof(P));
}

static void test_install_applet(void)
{
    /* TS 103 481 v16.6 6.5.3.2.4's 'EA' (page 83): what reaches the runtime. */
    static const uint8_t GOOD[] = { 0xEAu, 0x10u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                    0x81u, 0x04u, 0x00u, 0x01u, 0xFFu, 0x00u };
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    unsigned sw;
    uint8_t big[140];

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    sw = install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, GOOD, sizeof(GOOD));
    CHECK(done_00(sw));
    /* An instance now; deleted, so that the AID is free for the refusals below. */
    CHECK(done_00(delete_aid1()));
    /* Each refusal before the runtime, by the order of CIC v2.1 clause 5.8.4. */
    {
        static const struct {
            const char *what;
            uint8_t p1;
            uint8_t priv[3];
            uint8_t priv_len;
            uint8_t params[24];
            uint8_t params_len;
            unsigned sw;
        } R[] = {
            { "Security Domain from an applet's module", 0x04u, { 0x80u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6985u },
            { "DAP Verification without Security Domain", 0x04u, { 0x40u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Global Delete without Security Domain", 0x04u, { 0x00u, 0x10u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Final Application", 0x04u, { 0x00u, 0x02u, 0x00u }, 3u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Card Lock", 0x04u, { 0x10u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "Card Reset in [for install] alone", 0x04u, { 0x04u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6A80u },
            { "CVM Management, the MNO-SD's (unique)", 0x04u, { 0x02u }, 1u, { 0xC9u, 0x00u }, 2u, 0x6985u },
            { "'CB' Global Service", 0x04u, { 0x00u }, 1u, { 0xC9u, 0x00u, 0xEFu, 0x04u, 0xCBu, 0x02u, 0x01u, 0x00u }, 8u, 0x6A80u },
            { "'CA' and 'EA' together", 0x04u, { 0x00u }, 1u, { 0xEFu, 0x03u, 0xCAu, 0x01u, 0x00u, 0xEAu, 0x00u }, 7u, 0x6A80u },
            { "'C8' above the heap's room", 0x04u, { 0x00u }, 1u, { 0xEFu, 0x06u, 0xC8u, 0x04u, 0x00u, 0x10u, 0x00u, 0x00u }, 8u, 0x6A84u },
            { "'EA' '80' twice", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x14u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                                         0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u }, 22u, 0x6A80u },
            { "'EA' a member past its end", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x03u, 0x80u, 0x08u, 0x01u }, 5u, 0x6A80u },
            { "priority '00'", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u }, 12u, 0x6A80u },
            { "an MSL of parameter '02'", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x0Cu, 0x80u, 0x0Au, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x02u, 0x02u, 0x00u, 0x00u, 0x00u }, 14u, 0x6A80u },
            { "a TAR twice", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x10u, 0x80u, 0x0Eu, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x06u, 0xF0u, 0x01u, 0x01u, 0xF0u, 0x01u, 0x01u, 0x00u }, 18u, 0x6A80u },
            { "the issuer domain's TAR", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x0Du, 0x80u, 0x0Bu, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u }, 15u, 0x6A80u },
            { "'C3' without the toolkit parameters", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x0Au, 0xC3u, 0x08u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u }, 12u, 0x6A80u },
            { "'C3' with no DAP key on the ISD", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x14u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                                                         0xC3u, 0x08u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u }, 22u, 0x6985u },
            { "a second UICC file system entry", 0x04u, { 0x00u }, 1u, { 0xEAu, 0x0Au, 0x81u, 0x08u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u }, 12u, 0x6A80u },
            { "'CF' in [for install] alone", 0x04u, { 0x00u }, 1u, { 0xEFu, 0x03u, 0xCFu, 0x01u, 0x41u }, 5u, 0x6A80u },
        };
        size_t r;

        for (r = 0u; r < sizeof(R) / sizeof(R[0]); r++) {
            sw = install_aid1(R[r].p1, R[r].priv, R[r].priv_len, R[r].params, R[r].params_len);
            if (sw != R[r].sw) {
                printf("  sd install applet, %s: '%04X', expected '%04X'\n", R[r].what, sw, R[r].sw);
            }
            CHECK_EQ_U(sw, R[r].sw);
        }
    }
    /* The install parameters the runtime gives an instance: 127 octets at most (3 + the instance AID + 3 + 'C9''s value). */
    memset(big, 0, sizeof(big));
    big[0] = 0xC9u;
    big[1] = (uint8_t)(127u - 6u - module_len + 1u);
    CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, big, 2u + big[1]), 0x6A80u);
    big[1] = (uint8_t)(127u - 6u - module_len);
    sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, big, 2u + big[1]);
    CHECK(done_00(sw));
    CHECK(done_00(delete_aid1()));
    /* A load file or a module the registry does not have; the instance AID of a load file. */
    {
        urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
        uint8_t d[96];
        size_t len = for_install_data(d, APPLET_1, sizeof(APPLET_1), module, module_len, APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u,
                                      (const uint8_t[]){ 0xC9u, 0x00u }, 2u, 0u);

        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A88u);
        len = for_install_data(d, elf, elf_len, APPLET_1, sizeof(APPLET_1), APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u,
                               (const uint8_t[]){ 0xC9u, 0x00u }, 2u, 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A88u);
        len = for_install_data(d, elf, elf_len, module, module_len, elf, elf_len, (const uint8_t[]){ 0x00u }, 1u, (const uint8_t[]){ 0xC9u, 0x00u }, 2u, 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6985u);
        /* The module's own AID may be the instance's (CIC v2.1 clause 5.8.4.3): past the checks. */
        len = for_install_data(d, elf, elf_len, module, module_len, module, module_len, (const uint8_t[]){ 0x00u }, 1u, (const uint8_t[]){ 0xC9u, 0x00u },
                               2u, 0u);
        sw = command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len);
        CHECK(done_00(sw));
        CHECK(done_00(delete_aid1()));
        /* A domain that is not the load file's associated one nor its ancestor: '6985' (CIC v2.1 clause 3.3.3). */
        {
            urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM, false);

            len = for_install_data(d, elf, elf_len, module, module_len, APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u,
                                   (const uint8_t[]){ 0xC9u, 0x00u }, 2u, 0u);
            CHECK_EQ_U(command(urdos_sd_install, &am, 0xE6u, 0x04u, 0x00u, d, len), 0x6985u);
        }
        /* An empty load file AID belongs to the combined process: '6A88'. */
        len = for_install_data(d, NULL, 0u, module, module_len, APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u, (const uint8_t[]){ 0xC9u, 0x00u },
                               2u, 0u);
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x04u, 0x00u, d, len), 0x6A88u);
    }
    /* The Toolkit parameters DAP with the issuer's key '02' of version '11': a wrong one '6982', the right one past it (AES CMAC). */
    {
        static const uint8_t KEY[16] = { 0x2Bu, 0x7Eu, 0x15u, 0x16u, 0x28u, 0xAEu, 0xD2u, 0xA6u, 0xABu, 0xF7u, 0x15u, 0x88u, 0x09u, 0xCFu, 0x4Fu, 0x3Cu };
        static const uint8_t TK[8] = { 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
        urdos_sd_key key;
        uint8_t msg[1u + URDOS_APPLET_AID_MAX + 1u + 8u];
        uint8_t mac[8];
        uint8_t p[32] = { 0xEAu, 0x14u, 0x80u, 0x08u };

        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        key.mac_len = 8u;
        memcpy(key.data, KEY, 16u);
        test_work_begins();
        CHECK_EQ_U(urdos_sd_key_put(card.fs, MNO, URDOS_SD_DAP_VERSION, 2u, &key, NULL), URDOS_FS_OK);
        test_work_ends();
        /* Clause 8.2.1.3.2.2.1's DAP over the instance AID (AID1, the module's own) and the toolkit parameters, each with its length. */
        msg[0] = module_len;
        memcpy(&msg[1], module, module_len);
        msg[1u + module_len] = sizeof(TK);
        memcpy(&msg[2u + module_len], TK, sizeof(TK));
        CHECK(urdos_aes_cmac(KEY, 16u, msg, 2u + module_len + sizeof(TK), mac, sizeof(mac)));
        memcpy(&p[4], TK, sizeof(TK));
        p[12] = 0xC3u;
        p[13] = 0x08u;
        memcpy(&p[14], mac, sizeof(mac));
        p[21] ^= 0x01u;
        CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, p, 22u), 0x6982u);
        p[21] ^= 0x01u;
        sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, p, 22u);
        CHECK(done_00(sw));
        CHECK(done_00(delete_aid1()));

        /*
         * A55: the same key '02' of version '11' as triple DES of two and of three keys, TS 102 226 v12.0.0 clause
         * 8.2.1.3.2.2.3 (page 26): '80' padding, CBC with a zero chaining value, the whole last block (8 octets;
         * the MAC's own vectors in tests/test_tdea.c). A wrong DAP '6982', a DAP of 16 '6982', the right one taken.
         */
        {
            size_t klen;

            for (klen = 16u; klen <= 24u; klen += 8u) {
                size_t i;

                memset(&key, 0, sizeof(key));
                key.type = URDOS_SD_DES_TYPE;
                key.len = (uint8_t)klen;
                for (i = 0u; i < klen; i++) {
                    key.data[i] = (uint8_t)(0x13u + 7u * i);
                }
                /* The store adds a key and never overwrites one: the set '11' goes first. */
                test_work_begins();
                CHECK(urdos_sd_keyset_clear(card.fs, MNO, URDOS_SD_DAP_VERSION));
                CHECK_EQ_U(urdos_sd_key_put(card.fs, MNO, URDOS_SD_DAP_VERSION, 2u, &key, NULL), URDOS_FS_OK);
                test_work_ends();
                CHECK(urdos_tdea_mac(key.data, klen, URDOS_TDEA_PAD_80, msg, 2u + module_len + sizeof(TK), mac));
                memcpy(&p[14], mac, sizeof(mac));
                p[21] ^= 0x01u;
                CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, p, 22u), 0x6982u);
                p[21] ^= 0x01u;
                p[1] = 0x1Cu;
                p[13] = 0x10u;
                memcpy(&p[22], mac, sizeof(mac));
                CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, p, 30u), 0x6982u);
                p[1] = 0x14u;
                p[13] = 0x08u;
                sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, p, 22u);
                CHECK(done_00(sw));
                CHECK(done_00(delete_aid1()));
            }
            /*
             * A57: the Access Domain DAP with the triple DES key of 24 left in the set, TS 102 226 v12.0.0
             * clause 8.2.1.3.2.5.3 (page 29): over the instance AID, the UICC file system's AID (length 0, the
             * UICC's) and the access domain '00', each with its length; '80' padding, CBC from zero, 8 octets.
             * 'EA' { '80' TK, '81' { '00' '01' '00' '08' DAP } }: a wrong DAP '6982', the right one taken.
             */
            {
                uint8_t q[26] = { 0xEAu, 0x18u, 0x80u, 0x08u };
                uint8_t m2[1u + URDOS_APPLET_AID_MAX + 3u];

                memcpy(&q[4], TK, sizeof(TK));
                q[12] = 0x81u;
                q[13] = 0x0Cu;
                q[14] = 0x00u;
                q[15] = 0x01u;
                q[16] = 0x00u;
                q[17] = 0x08u;
                m2[0] = module_len;
                memcpy(&m2[1], module, module_len);
                m2[1u + module_len] = 0x00u;
                m2[2u + module_len] = 0x01u;
                m2[3u + module_len] = 0x00u;
                CHECK_EQ_U(key.len, 24u);
                CHECK(urdos_tdea_mac(key.data, key.len, URDOS_TDEA_PAD_80, m2, 4u + module_len, mac));
                memcpy(&q[18], mac, sizeof(mac));
                q[25] ^= 0x01u;
                CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q, sizeof(q)), 0x6982u);
                q[25] ^= 0x01u;
                sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q, sizeof(q));
                CHECK(done_00(sw));
                CHECK(done_00(delete_aid1()));
            }
        }
        /*
         * A28, A58: the Access Domain DAP with the AES key '02' of version '11', TS 102 226 v19 clause 8.2.1.3.2.5.3
         * (page 30): an AES CMAC over the instance AID, the file system's AID (length 0, the UICC's) and the access
         * domain parameter '00', each with its length; as long as the key's MAC (8). 'EA' { '80' TK, '81' { '00'
         * '01' '00' '08' DAP } }: a wrong DAP '6982', a DAP of 16 '6982', a DAP over another access domain '6982',
         * the right one taken. TS 103 481 v16.6 case 6.5.3.2.44's step 1 on the card's side (O_AD_DAP_AES).
         */
        {
            uint8_t q[26] = { 0xEAu, 0x18u, 0x80u, 0x08u };
            uint8_t q16[34] = { 0xEAu, 0x20u, 0x80u, 0x08u };
            uint8_t m2[1u + URDOS_APPLET_AID_MAX + 3u];
            uint8_t mac16[16];

            memset(&key, 0, sizeof(key));
            key.type = URDOS_SD_AES_TYPE;
            key.len = 16u;
            key.mac_len = 8u;
            memcpy(key.data, KEY, 16u);
            test_work_begins();
            CHECK(urdos_sd_keyset_clear(card.fs, MNO, URDOS_SD_DAP_VERSION));
            CHECK_EQ_U(urdos_sd_key_put(card.fs, MNO, URDOS_SD_DAP_VERSION, 2u, &key, NULL), URDOS_FS_OK);
            test_work_ends();
            memcpy(&q[4], TK, sizeof(TK));
            q[12] = 0x81u;
            q[13] = 0x0Cu;
            q[14] = 0x00u;
            q[15] = 0x01u;
            q[16] = 0x00u;
            q[17] = 0x08u;
            m2[0] = module_len;
            memcpy(&m2[1], module, module_len);
            m2[1u + module_len] = 0x00u;
            m2[2u + module_len] = 0x01u;
            /* Over the access domain '01' first: a DAP of another parameter is refused. */
            m2[3u + module_len] = 0x01u;
            CHECK(urdos_aes_cmac(KEY, 16u, m2, 4u + module_len, mac, sizeof(mac)));
            memcpy(&q[18], mac, sizeof(mac));
            CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q, sizeof(q)), 0x6982u);
            m2[3u + module_len] = 0x00u;
            CHECK(urdos_aes_cmac(KEY, 16u, m2, 4u + module_len, mac, sizeof(mac)));
            memcpy(&q[18], mac, sizeof(mac));
            q[25] ^= 0x01u;
            CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q, sizeof(q)), 0x6982u);
            q[25] ^= 0x01u;
            /* The whole CMAC of 16 where the key's MAC is 8: '6982'. */
            CHECK(urdos_aes_cmac(KEY, 16u, m2, 4u + module_len, mac16, sizeof(mac16)));
            memcpy(&q16[4], &q[4], 14u);
            q16[13] = 0x14u;
            q16[17] = 0x10u;
            memcpy(&q16[18], mac16, sizeof(mac16));
            CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q16, sizeof(q16)), 0x6982u);
            sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, q, sizeof(q));
            CHECK(done_00(sw));
            CHECK(done_00(delete_aid1()));
        }
    }
}

/* ---- DELETE [key] ---- */

static unsigned delete_key(const urdos_sd_call *call, int id, int version)
{
    uint8_t d[8];
    size_t at = 0u;

    if (id >= 0) {
        d[at++] = 0xD0u;
        d[at++] = 0x01u;
        d[at++] = (uint8_t)id;
    }
    if (version >= 0) {
        d[at++] = 0xD2u;
        d[at++] = 0x01u;
        d[at++] = (uint8_t)version;
    }
    return command(urdos_sd_delete, call, 0xE4u, 0x00u, 0x00u, d, at);
}

static void test_delete_key(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call ssd = call_of(URDOS_SD_BY_SCP03, SSD_SELECTABLE, false);
    urdos_sd_keyset set;

    card_with(TEST_ON_SLICE_PAGE);
    /* One key: 'D0' and 'D2'; the set stays with the others. */
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x30u, &set) && set.keys[2].type != 0u);
    CHECK(done_00(delete_key(&mno, 3, 0x30)));
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x30u, &set) && set.keys[2].type == 0u && set.keys[0].type != 0u && urdos_sd_keyset_present(card.fs, MNO, 0x30u));
    CHECK_EQ_U(delete_key(&mno, 3, 0x30), 0x6A88u);
    /* 'D0' alone: key '01' of every set ('02' and '30'). */
    CHECK(done_00(delete_key(&mno, 1, -1)));
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x02u, &set) && set.keys[0].type == 0u && set.keys[1].type != 0u);
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x30u, &set) && set.keys[0].type == 0u && set.keys[1].type != 0u);
    /* 'D2' alone: the whole set; the last key of a set: the set goes. */
    CHECK(done_00(delete_key(&ssd, -1, 0x30)));
    CHECK(!urdos_sd_keyset_present(card.fs, SSD_SELECTABLE, 0x30u));
    CHECK_EQ_U(delete_key(&ssd, -1, 0x30), 0x6A88u);
    CHECK(done_00(delete_key(&mno, 2, 0x30)));
    CHECK(!urdos_sd_keyset_present(card.fs, MNO, 0x30u));
    /* No such version, key identifier, a version no key set has, the fields as they may not be. */
    CHECK_EQ_U(delete_key(&mno, -1, 0x31), 0x6A88u);
    CHECK_EQ_U(delete_key(&mno, -1, 0x20), 0x6A88u);
    CHECK_EQ_U(delete_key(&mno, 0, 0x02), 0x6A88u);
    CHECK_EQ_U(delete_key(&mno, 4, 0x02), 0x6A88u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD2u, 0x02u, 0x02u, 0x00u }, 4u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD2u, 0x01u, 0x02u, 0xD2u, 0x01u, 0x02u }, 6u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0xD2u, 0x01u, 0x02u, 0x4Fu, 0x05u, 1, 2, 3, 4, 5 }, 10u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x40u, (const uint8_t[]){ 0xD2u, 0x01u, 0x02u }, 3u), 0x6A86u);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x02u));
}

/* ---- DELETE [card content] ---- */

static void test_delete_content(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM, false);
    static const uint8_t P80[] = { 0x80u };
    static const uint8_t C9[] = { 0xC9u, 0x00u };
    urdos_load_file_record e;
    urdos_sd sd;
    uint8_t x;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len;

    card_with(TEST_ON_SLICE_PAGE);
    /*
     * The command: P1 b8 a part of a chain ('90 00', nothing done), an RFU bit of P1 and RFU P2 '6A86' (the
     * first ends the chain); no data, a bad TLV, a token, an AID of four octets '6A80'; nothing of the AID '6A88'.
     */
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x80u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x07u, 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x58u }, 9u),
               0x9000u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x81u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x07u, 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x58u }, 9u),
               0x6A86u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x01u, (const uint8_t[]){ 0x4Fu, 0x07u, 0xF0u, 0x47u, 0x32u, 0x53u, 0x53u, 0x44u, 0x58u }, 9u),
               0x6A86u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, NULL, 0u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x08u, 0xF0u }, 3u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x04u, 1, 2, 3, 4 }, 6u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x05u, 1, 2, 3, 4, 5, 0x9Eu, 0x01u, 0x00u }, 10u), 0x6A80u);
    CHECK_EQ_U(command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x05u, 1, 2, 3, 4, 5, 0xB6u, 0x00u }, 9u), 0x6A80u);
    CHECK_EQ_U(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X)), 0x6A88u);
    /* The ISD, and a domain deleting itself: '6985'; without AM, on another domain's keys, not authenticated. */
    CHECK_EQ_U(delete_aid(&mno, 0x00u, MNO_SD, sizeof(MNO_SD)), 0x6985u);
    {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP03, SSD_SELECTABLE, false);
        uint8_t ssd3[8];

        memcpy(ssd3, MNO_SD, sizeof(ssd3));
        ssd3[7] = SSD_INSTALLED;
        CHECK_EQ_U(delete_aid(&c, 0x00u, ssd3, sizeof(ssd3)), 0x6985u);
        c = mno;
        c.key_domain = SSD_AM;
        CHECK_EQ_U(delete_aid(&c, 0x00u, ssd3, sizeof(ssd3)), 0x6982u);
        c = mno;
        c.level = 0u;
        CHECK_EQ_U(delete_aid(&c, 0x00u, ssd3, sizeof(ssd3)), 0x6982u);
        /* Domain 3 of the profile: associated with the MNO-SD, which deletes it. */
        CHECK(done_00(delete_aid(&mno, 0x00u, ssd3, sizeof(ssd3))));
        CHECK_EQ_U(index_of(ssd3, sizeof(ssd3)), 0xFFu);
        CHECK(!urdos_sd_keyset_present(card.fs, SSD_INSTALLED, 0x30u));
    }
    /* A domain with a domain associated with it, a load file associated with it, Mandated DAP, selected on another channel. */
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_X, sizeof(NEW_X), P80, 1u, C9, sizeof(C9))));
    x = index_of(NEW_X, sizeof(NEW_X));
    card.channels_open |= 1u << 2;
    card.channels[2].application = (uint8_t)URDOS_APPLICATION_SD;
    card.channels[2].domain = x;
    card.channels[2].domain_platform = false;
    CHECK_EQ_U(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X)), 0x6985u);
    card.channels_open &= ~(1u << 2);
    test_work_begins();
    CHECK(urdos_sd_read(card.fs, x, &sd));
    sd.privileges[0] = 0xC1u;
    CHECK(urdos_sd_write(card.fs, x, &sd));
    test_work_ends();
    CHECK_EQ_U(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X)), 0x6985u);
    test_work_begins();
    sd.privileges[0] = 0x80u;
    CHECK(urdos_sd_write(card.fs, x, &sd));
    test_work_ends();
    /* The domain with AM, not associated, without Global Delete, against the MNO-SD's '83' ('08': DM, not built): '6985'. */
    CHECK_EQ_U(delete_aid(&am, 0x00u, NEW_X, sizeof(NEW_X)), 0x6985u);
    /* P2 '80' with a domain's AID: "only the AID of the Executable Load File". */
    CHECK_EQ_U(delete_aid(&mno, 0x80u, NEW_X, sizeof(NEW_X)), 0x6A80u);
    /* Card Reset goes back to the ISD with the domain that held it. */
    CHECK(done_00(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X))));
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_X, sizeof(NEW_X), (const uint8_t[]){ 0x84u, 0x80u, 0x00u }, 3u, C9, sizeof(C9))));
    CHECK(urdos_sd_read(card.fs, MNO, &sd) && (sd.privileges[0] & 0x04u) == 0u);
    CHECK(done_00(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X))));
    CHECK(urdos_sd_read(card.fs, MNO, &sd) && (sd.privileges[0] & 0x04u) != 0u);
    CHECK_EQ_U(index_of(NEW_X, sizeof(NEW_X)), 0xFFu);
    /* Load files: a library and its dependent; the dependent first, then the library; P2 '80' with no applet as P2 '00'. */
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWSERVER), 0x9000u);
    CHECK(entry_of(0u, PKG_FWSERVER, &e));
    aid_len = package_aid(PKG_FWLIB, aid);
    CHECK_EQ_U(delete_aid(&mno, 0x00u, aid, aid_len), 0x6985u);
    CHECK(entry_of(0u, PKG_FWSERVER, &e));
    CHECK_EQ_U(delete_aid(&am, 0x00u, aid, aid_len), 0x6985u);
    {
        uint8_t server[URDOS_APPLET_AID_MAX];
        uint8_t server_len = package_aid(PKG_FWSERVER, server);

        CHECK(done_00(delete_aid(&mno, 0x80u, server, server_len)));
        CHECK(!entry_of(0u, PKG_FWSERVER, &e));
        CHECK(done_00(delete_aid(&mno, 0x00u, aid, aid_len)));
        CHECK(!entry_of(0u, PKG_FWLIB, &e));
        CHECK(package_area(0u) == NULL || urdos_applet_rt_load_files_sound(package_area(0u)));
        /* The same load file loaded again after its deletion. */
        CHECK_EQ_U(load_package(&mno, PKG_FWLIB), 0x9000u);
        CHECK_EQ_U(load_package(&mno, PKG_FWSERVER), 0x9000u);
        CHECK(done_00(delete_aid(&mno, 0x00u, server, server_len)));
        CHECK(done_00(delete_aid(&mno, 0x00u, aid, aid_len)));
    }
    /* The ISD-A's own load file, by the ISD-A. */
    {
        urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);

        aid_len = package_aid(PKG_FWLIB, aid);
        CHECK_EQ_U(load_package(&isda, PKG_FWLIB), 0x9000u);
        CHECK(entry_of(ISDA, PKG_FWLIB, &e));
        CHECK_EQ_U(delete_aid(&mno, 0x00u, aid, aid_len), 0x6A88u);
        CHECK(done_00(delete_aid(&isda, 0x00u, aid, aid_len)));
        CHECK(!entry_of(ISDA, PKG_FWLIB, &e));
        CHECK_EQ_U(delete_aid(&isda, 0x00u, ISD_A, sizeof(ISD_A)), 0x6985u);
    }
}

/* ---- a hierarchy (P2 '40') and Self-Removal (P2 '20') ---- */

static void test_delete_hierarchy(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM, false);
    static const uint8_t C9[] = { 0xC9u, 0x00u };
    urdos_load_file_record e;
    uint8_t x;
    uint8_t z;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len;

    card_with(TEST_ON_SLICE_PAGE);
    /* X with AM below the MNO-SD, Z below X; a load file associated with X. */
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_X, sizeof(NEW_X), (const uint8_t[]){ 0x80u, 0xC0u, 0x00u }, 3u, C9, sizeof(C9))));
    x = index_of(NEW_X, sizeof(NEW_X));
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, x, URDOS_SD_PERSONALIZED));
    test_work_ends();
    {
        urdos_sd_call xc = call_of(URDOS_SD_BY_SCP03, x, false);

        CHECK(done_00(install_sd(&xc, 0x0Cu, NEW_Z, sizeof(NEW_Z), (const uint8_t[]){ 0x80u, 0x80u, 0x00u }, 3u, C9, sizeof(C9))));
        z = index_of(NEW_Z, sizeof(NEW_Z));
        CHECK(urdos_sd_is_ancestor(card.fs, x, z));
        test_work_begins();
        CHECK(urdos_sd_life_cycle_write(card.fs, z, URDOS_SD_PERSONALIZED));
        test_work_ends();
        /* X's own load file, associated with X. */
        CHECK_EQ_U(load_package(&xc, PKG_FWLIB), 0x9000u);
    }
    CHECK(entry_of(0u, PKG_FWLIB, &e));
    /* P2 '00' of X: Z and the load file are associated below it: '6985'. */
    CHECK_EQ_U(delete_aid(&mno, 0x00u, NEW_X, sizeof(NEW_X)), 0x6985u);
    /* P2 '40' needs Global Delete; the ISD and the domain performing it are no hierarchy to delete; an AID of no domain '6A88'. */
    CHECK_EQ_U(delete_aid(&am, 0x40u, NEW_X, sizeof(NEW_X)), 0x6985u);
    CHECK_EQ_U(delete_aid(&mno, 0x40u, MNO_SD, sizeof(MNO_SD)), 0x6985u);
    aid_len = package_aid(PKG_FWLIB, aid);
    CHECK_EQ_U(delete_aid(&mno, 0x40u, aid, aid_len), 0x6A88u);
    /* Selected elsewhere: '6985', nothing deleted. */
    card.channels_open |= 1u << 3;
    card.channels[3].application = (uint8_t)URDOS_APPLICATION_SD;
    card.channels[3].domain = z;
    CHECK_EQ_U(delete_aid(&mno, 0x40u, NEW_X, sizeof(NEW_X)), 0x6985u);
    card.channels_open &= ~(1u << 3);
    CHECK(index_of(NEW_Z, sizeof(NEW_Z)) == z && entry_of(0u, PKG_FWLIB, &e));
    /*
     * Register UD-41: a load file of the hierarchy that one outside it imports would be "Logically
     * Deleted with References" by GPCS v2.4 clause 9.5.4 (page 137); the card keeps no such mark and
     * refuses the deletion instead: '6985', nothing deleted. The importer gone, the hierarchy goes.
     */
    {
        uint8_t server[URDOS_APPLET_AID_MAX];
        uint8_t server_len;

        CHECK_EQ_U(load_package(&mno, PKG_FWSERVER), 0x9000u);
        CHECK_EQ_U(delete_aid(&mno, 0x40u, NEW_X, sizeof(NEW_X)), 0x6985u);
        CHECK(index_of(NEW_X, sizeof(NEW_X)) == x && index_of(NEW_Z, sizeof(NEW_Z)) == z && entry_of(0u, PKG_FWLIB, &e));
        server_len = package_aid(PKG_FWSERVER, server);
        CHECK(done_00(delete_aid(&mno, 0x00u, server, server_len)));
    }
    /* The whole hierarchy: X, Z, the load file. */
    CHECK(done_00(delete_aid(&mno, 0x40u, NEW_X, sizeof(NEW_X))));
    CHECK(index_of(NEW_X, sizeof(NEW_X)) == 0xFFu && index_of(NEW_Z, sizeof(NEW_Z)) == 0xFFu && !entry_of(0u, PKG_FWLIB, &e));
    /* Self-Removal: a domain with the privilege removes itself and what is below it; the AID has to be its own; the MNO-SD does not. */
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_X, sizeof(NEW_X), (const uint8_t[]){ 0x80u, 0x80u, 0x04u }, 3u, C9, sizeof(C9))));
    x = index_of(NEW_X, sizeof(NEW_X));
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, x, URDOS_SD_PERSONALIZED));
    test_work_ends();
    {
        urdos_sd_call xc = call_of(URDOS_SD_BY_SCP03, x, false);
        urdos_sd_call sel = call_of(URDOS_SD_BY_SCP03, SSD_SELECTABLE, false);
        uint8_t ssd1[8];

        memcpy(ssd1, MNO_SD, sizeof(ssd1));
        ssd1[7] = SSD_SELECTABLE;
        CHECK_EQ_U(delete_aid(&xc, 0x20u, MNO_SD, sizeof(MNO_SD)), 0x6A80u);
        CHECK_EQ_U(delete_aid(&sel, 0x20u, ssd1, sizeof(ssd1)), 0x6985u);
        CHECK_EQ_U(delete_aid(&mno, 0x20u, MNO_SD, sizeof(MNO_SD)), 0x6985u);
        card.sel.application = (uint8_t)URDOS_APPLICATION_SD;
        card.sel.domain = x;
        card.sel.domain_platform = false;
        CHECK(done_00(delete_aid(&xc, 0x20u, NEW_X, sizeof(NEW_X))));
        CHECK_EQ_U(index_of(NEW_X, sizeof(NEW_X)), 0xFFu);
        /* "Deselect the SD": the channel stays open with nothing selected. */
        CHECK_EQ_U(card.sel.application, (uint8_t)URDOS_APPLICATION_NONE);
    }
}

/* ---- the power cut at every flash operation of an INSTALL and of a DELETE ---- */

static unsigned command_quiet(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                              size_t len, bool *kept)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw = 0u;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    *kept = false;
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        sw = handler(&card, call, &cmd, &resp);
        *kept = urdos_tx_commit(urdos_card_tx(&card));
    }
    return sw;
}

/*
 * `what` 0: INSTALL [for install and make selectable] of a domain with its parameters; 1: DELETE of that domain; 2: DELETE
 * of a load file. After a cut at every operation in three styles the card starts, and the object is there whole (with its
 * parameters, or its registry entry and image) or not at all, and the command goes through again where it is not done.
 */
static void test_power(test_backing backing, unsigned what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const uint8_t C9[] = { 0xC9u, 0x06u, 0x82u, 0x01u, 0x20u, 0x83u, 0x01u, 0x20u };
    static const char *const NAMES[3] = { "INSTALL of a domain", "DELETE of a domain", "DELETE of a load file" };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t d[96];
    size_t len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len = package_aid(PKG_FWLIB, aid);
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;
    bool kept = false;
    urdos_load_file_record e;

    card_with(backing);
    if (what == 1u) {
        CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_X, sizeof(NEW_X), (const uint8_t[]){ 0x80u }, 1u, C9, sizeof(C9))));
    } else if (what == 2u) {
        CHECK_EQ_U(load_package(&mno, PKG_FWLIB), 0x9000u);
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give();
    if (what == 0u) {
        len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), NEW_X, sizeof(NEW_X), (const uint8_t[]){ 0x80u }, 1u, C9,
                               sizeof(C9), 0u);
    } else {
        d[0] = 0x4Fu;
        d[1] = (what == 1u) ? (uint8_t)sizeof(NEW_X) : aid_len;
        memcpy(&d[2], (what == 1u) ? NEW_X : aid, d[1]);
        len = 2u + d[1];
    }
    card_flash.ops = 0u;
    CHECK_EQ_U(command_quiet((what == 0u) ? urdos_sd_install : urdos_sd_delete, &mno, (what == 0u) ? 0xE6u : 0xE4u, (what == 0u) ? 0x0Cu : 0x00u,
                             0x00u, d, len, &kept),
               0x9000u);
    CHECK(kept);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool there;
        bool whole = true;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)command_quiet((what == 0u) ? urdos_sd_install : urdos_sd_delete, &mno, (what == 0u) ? 0xE6u : 0xE4u, (what == 0u) ? 0x0Cu : 0x00u, 0x00u, d,
                            len, &kept);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  sd install, %s, %s: after a cut at operation %lu (style %u) the card does not start\n", test_backing_name(backing), NAMES[what],
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        place_give();
        if (what == 2u) {
            there = entry_of(0u, PKG_FWLIB, &e);
            whole = package_area(0u) == NULL || urdos_applet_rt_load_files_sound(package_area(0u));
        } else {
            urdos_sd_install_params kept_params;
            uint8_t i = index_of(NEW_X, sizeof(NEW_X));

            there = i != 0xFFu;
            whole = !there || (urdos_sd_install_params_read(card.fs, i, false, &kept_params) && kept_params.kept && kept_params.accept_deletion == 0x20u);
            /* The domain and its counters' object, both or neither. */
            whole = whole && domains_with_counters();
        }
        CHECK(whole);
        if (there == (what == 0u)) {
            after++;
        } else {
            before++;
            /* Not done: the command goes through whole now. */
            if (!done_00(command((what == 0u) ? urdos_sd_install : urdos_sd_delete, &mno, (what == 0u) ? 0xE6u : 0xE4u, (what == 0u) ? 0x0Cu : 0x00u,
                                 0x00u, d, len))) {
                CHECK(false);
                printf("  sd install, %s, %s: after a cut at operation %lu (style %u) the command does not go through again\n",
                       test_backing_name(backing), NAMES[what], (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    printf("sd install, %s, %s: the power cut at each of %lu flash operations in 3 styles: %u times not done (and done whole after), %u times done whole\n",
           test_backing_name(backing), NAMES[what], total, before, after);
}

/*
 * A domain refused for want of room, on a path that writes: two entries free and room for the
 * counters' object (252 octets) but not the record beside it (38), so urdos_sd_create makes the
 * object, the record does not go in and the object is taken back (core/src/sd.c). A power cut at each
 * flash operation of that, in three styles, on every stored backing: after the next start no record
 * and no counters' object at the index, every domain still with its object, the room as it was.
 */
static void test_power_refused(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const uint8_t filler[URDOS_OBJECT_SIZE_MAX] = { 0u };
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_file_spec ef;
    urdos_node made = URDOS_NODE_NONE;
    urdos_object_info info;
    urdos_sd sd;
    uint32_t room;
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned fillers = 0u;
    uint8_t index = URDOS_SD_MAX;
    uint8_t i;

    fresh_on(backing, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    for (i = URDOS_SD_MAX; i-- > 0u && index == URDOS_SD_MAX;) {
        if (index_free_of_both(i)) {
            index = i;
        }
    }
    CHECK(index < URDOS_SD_MAX);
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)sizeof(NEW_X);
    memcpy(sd.aid, NEW_X, sizeof(NEW_X));
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = index;
    /* The room brought between 252 and 289 octets: one EF, then filler objects of no domain (bounded to 8; one, as a rule). */
    test_work_begins();
    room = urdos_fs_room(card.fs);
    if (room > 600u) {
        memset(&ef, 0, sizeof(ef));
        ef.kind = URDOS_FILE_EF_TRANSPARENT;
        ef.fid = 0x6FE7u;
        ef.parent = urdos_fs_mf(card.fs);
        ef.lcs = URDOS_LCS_ACTIVATED;
        ef.arr_fid = 0x2F06u;
        ef.arr_record = 1u;
        ef.link = URDOS_NODE_NONE;
        ef.size = room - 300u;
        CHECK_EQ_U(urdos_fs_create(card.fs, &ef, &made), URDOS_FS_OK);
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_SD_KEY;
    info.owner = urdos_fs_mf(card.fs);
    while (fillers < 8u && urdos_fs_room(card.fs) >= URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE) {
        uint32_t more = urdos_fs_room(card.fs) - (URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE / 2u);

        info.variant = (uint8_t)(0xE8u + fillers);
        info.size = (uint16_t)((more > URDOS_OBJECT_SIZE_MAX) ? URDOS_OBJECT_SIZE_MAX : more);
        CHECK_EQ_U(urdos_fs_object_create(card.fs, &info, filler), URDOS_FS_OK);
        fillers++;
    }
    test_work_ends();
    room = urdos_fs_room(card.fs);
    CHECK(room >= URDOS_OTA_COUNTER_OCTETS && room < URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE);
    CHECK(urdos_sd_objects_room(card.fs, 2u, 0u));
    if (!urdos_sd_objects_room(card.fs, 2u, 0u)) {
        printf("  sd install, %s: %u of %u object entries taken, %u fillers, room %lu\n", test_backing_name(backing),
               (unsigned)card.fs->object_count, (unsigned)card.fs->object_capacity, fillers, (unsigned long)room);
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    /* Uncut: refused FULL, and it wrote (the object made, then taken back), so the cuts below land inside that. */
    card_flash.ops = 0u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_ERR_FULL);
    test_work_ends();
    total = card_flash.ops;
    CHECK(total >= 2u);
    CHECK(index_free_of_both(index) && domains_with_counters());
    CHECK_EQ_U(urdos_fs_room(card.fs), room);
    for (cut = 1u; cut <= total * 3u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        if (urdos_tx_begin(urdos_card_tx(&card))) {
            (void)urdos_sd_create(card.fs, index, &sd);
            (void)urdos_tx_commit(urdos_card_tx(&card));
        }
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  sd install, %s, a domain refused for room: after a cut at operation %lu (style %u) the card does not start\n",
                   test_backing_name(backing), (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        CHECK(index_free_of_both(index) && domains_with_counters());
        CHECK_EQ_U(urdos_fs_room(card.fs), room);
        CHECK(!card_flash.violation);
        before++;
    }
    printf("sd install, %s, a domain refused for room (the counters' object made and taken back): the power cut at each of %lu flash "
           "operations in 3 styles, %u times no record and no object after\n",
           test_backing_name(backing), total, before);
}

/* ---- the instance behind INSTALL and DELETE: an applet's life under the domain's commands ---- */

/* 'EA' of the tests: toolkit parameters (priority 1, text 16, one menu entry at position 1 with identifier 1, TAR 'F0 01 01') and the UICC file system's access ('FF'). */
static const uint8_t EA_VALUE[] = { 0x80u, 0x0Du, 0x01u, 0x00u, 0x10u, 0x01u, 0x01u, 0x01u, 0x00u, 0x00u, 0x03u, 0xF0u, 0x01u, 0x01u, 0x00u,
                                    0x81u, 0x04u, 0x00u, 0x01u, 0xFFu, 0x00u };
static const uint8_t PROVIDER[] = { 0x01u, 0x02u, 0x03u, 0x04u };
static uint8_t card_out[URDOS_RESPONSE_MAX + 2u];

/* The install parameters of the tests: 'C9' empty; 'EF' with 'C8' 256, 'C7' 64 and `cf` (0: none); 'EA'; 'B6' with '5F20'. */
static size_t applet_params(uint8_t *d, uint8_t cf)
{
    size_t at = 0u;

    d[at++] = 0xC9u;
    d[at++] = 0x00u;
    d[at++] = 0xEFu;
    d[at++] = cf != 0u ? 0x0Bu : 0x08u;
    d[at++] = 0xC8u;
    d[at++] = 0x02u;
    d[at++] = 0x01u;
    d[at++] = 0x00u;
    d[at++] = 0xC7u;
    d[at++] = 0x02u;
    d[at++] = 0x00u;
    d[at++] = 0x40u;
    if (cf != 0u) {
        d[at++] = 0xCFu;
        d[at++] = 0x01u;
        d[at++] = cf;
    }
    d[at++] = 0xEAu;
    d[at++] = (uint8_t)sizeof(EA_VALUE);
    memcpy(&d[at], EA_VALUE, sizeof(EA_VALUE));
    at += sizeof(EA_VALUE);
    d[at++] = 0xB6u;
    d[at++] = (uint8_t)(3u + sizeof(PROVIDER));
    d[at++] = 0x5Fu;
    d[at++] = 0x20u;
    d[at++] = (uint8_t)sizeof(PROVIDER);
    memcpy(&d[at], PROVIDER, sizeof(PROVIDER));
    return at + sizeof(PROVIDER);
}

/* A command through the card's frame on a channel 0 to 3 (urdos_card_apdu: its own transaction). */
static unsigned card_apdu(uint8_t channel, const uint8_t *apdu, size_t n)
{
    uint8_t a[32];
    size_t len;

    memcpy(a, apdu, n);
    a[0] = (uint8_t)(a[0] | channel);
    len = urdos_card_apdu(&card, a, n, card_out, sizeof(card_out));
    return len >= 2u ? ((unsigned)card_out[len - 2u] << 8) | card_out[len - 1u] : 0u;
}

static unsigned select_on(uint8_t channel, const uint8_t *aid, uint8_t aid_len)
{
    /* P2 '04': the FCP of a file system's ADF (TS 102 221 v18.4 Table 11.2), the applet's process of a SELECT for an applet (the runtime's selection). */
    uint8_t a[5u + URDOS_APPLET_AID_MAX] = { 0x00u, 0xA4u, 0x04u, 0x04u };

    a[4] = aid_len;
    memcpy(&a[5], aid, aid_len);
    return card_apdu(channel, a, 5u + aid_len);
}

/*
 * The basic channel's applet deselected by the SELECT of the MNO-SD by its AID (another selection; a SELECT
 * by file identifier would be the applet's own command), so that a handler called after it runs on channel 0.
 */
static void basic_on_mf(void)
{
    uint8_t a[5u + sizeof(MNO_SD)] = { 0x00u, 0xA4u, 0x04u, 0x00u, (uint8_t)sizeof(MNO_SD) };

    memcpy(&a[5], MNO_SD, sizeof(MNO_SD));
    {
        unsigned sw = card_apdu(0u, a, sizeof(a));

        CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x6100u);
    }
    CHECK(card.sel.application != (uint8_t)URDOS_APPLICATION_APPLET);
}

static bool aid1_entry(urdos_applet_record *e)
{
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t i;

    if (!module_loaded(elf, &elf_len, module, &module_len)) {
        return false;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(&card, 0u, i, e) && e->aid_len == module_len && memcmp(e->aid, module, module_len) == 0) {
            return true;
        }
    }
    return false;
}

/* The entry as INSTALL with applet_params(cf) and privileges `priv` leaves it, and its Toolkit Registry entry. */
static bool entry_whole(const urdos_applet_record *e, uint8_t life_cycle, uint8_t cf)
{
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t tk = 0u;
    uint8_t v[3] = { 0u, 0u, 0u };

    return module_loaded(elf, &elf_len, module, &module_len) && e->life_cycle == life_cycle && e->load_file_aid_len == elf_len &&
           memcmp(e->load_file_aid, elf, elf_len) == 0 && e->module_aid_len == module_len && memcmp(e->module_aid, module, module_len) == 0 &&
           e->sd_aid_len == sizeof(MNO_SD) && memcmp(e->sd_aid, MNO_SD, sizeof(MNO_SD)) == 0 && e->quota == 0x100u && e->volatile_quota == 0x40u &&
           e->implicit_count == (cf != 0u ? 1u : 0u) && (cf == 0u || e->implicit[0] == cf) && e->system_len == sizeof(EA_VALUE) &&
           memcmp(e->system, EA_VALUE, sizeof(EA_VALUE)) == 0 && e->provider_len == sizeof(PROVIDER) && memcmp(e->provider, PROVIDER, sizeof(PROVIDER)) == 0 &&
           !e->personalizable && urdos_toolkit_entry_of(&card, e->instance, &tk) &&
           urdos_toolkit_record_read(&card, tk, (uint16_t)offsetof(urdos_tk_record, priority), v, 1u) && v[0] == 0x01u &&
           urdos_toolkit_record_read(&card, tk, (uint16_t)offsetof(urdos_tk_record, tars), v, 3u) && v[0] == 0xF0u && v[1] == 0x01u && v[2] == 0x01u;
}

/*
 * INSTALL [for install and make selectable] makes the instance with its whole entry; TS 103 481 v16.6 6.5.1.1 (page 79):
 * selected on a logical channel, refused deletion while it is active there (GPCS v2.4 page 128: "If the Application is
 * selected on another logical channel this Application cannot be deleted"), the channel closed, DELETE '90 00' with the
 * '00', SELECT '6A 82'; then installed again in the same place with the same TAR.
 */
static void test_applet_life(void)
{
    static const uint8_t OPEN[] = { 0x00u, 0x70u, 0x00u, 0x00u, 0x01u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len = applet_params(params, 0x41u);
    urdos_applet_record e;
    urdos_access_domain ad;
    uint8_t close[4] = { 0x00u, 0x70u, 0x80u, 0x00u };
    uint8_t tk = 0u;
    uint16_t id;
    uint8_t ch;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e) && entry_whole(&e, 0x07u, 0x41u));
    id = e.instance;
    CHECK(e.privileges[0] == 0u && e.privileges[1] == 0u && e.privileges[2] == 0u);
    /* urdos_install_access_domain: the UICC file system's access domain from '81'; no ADF's. */
    CHECK(urdos_install_access_domain(&card, 0u, id, NULL, 0u, &ad));
    CHECK(!urdos_install_access_domain(&card, 0u, id, MNO_SD, sizeof(MNO_SD), &ad));
    /* The TAR is the instance's now (TS 102 226 v19 clause 8.2.1.3.2.7): an applet of another AID with it is '6A80' (the check over the entry). */
    {
        uint8_t d[160];
        size_t len = for_install_data(d, elf, elf_len, module, module_len, APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u, params,
                                      params_len, 0u);

        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x0Cu, 0x00u, d, len), 0x6A80u);
    }
    CHECK_EQ_U(card_apdu(0u, OPEN, sizeof(OPEN)), 0x9000u);
    ch = card_out[0];
    CHECK(ch >= 1u && ch <= 3u);
    if (ch < 1u || ch > 3u) {
        return;
    }
    CHECK_EQ_U(select_on(ch, module, module_len), 0x9000u);
    CHECK(urdos_applet_rt_applet_active(&card, 0u, id, 0u));
    basic_on_mf();
    CHECK_EQ_U(delete_aid1(), 0x6985u);
    CHECK(aid1_entry(&e) && entry_whole(&e, 0x07u, 0x41u));
    close[3] = ch;
    CHECK_EQ_U(card_apdu(0u, close, sizeof(close)), 0x9000u);
    CHECK(!urdos_applet_rt_applet_active(&card, 0u, id, 0u));
    CHECK(done_00(delete_aid1()));
    CHECK(!aid1_entry(&e));
    CHECK(!urdos_toolkit_entry_of(&card, id, &tk));
    CHECK(!urdos_install_access_domain(&card, 0u, id, NULL, 0u, &ad));
    CHECK_EQ_U(select_on(0u, module, module_len), 0x6A82u);
    CHECK_EQ_U(delete_aid1(), 0x6A88u);
    /* The place, the AID and the TAR are free again. */
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e) && entry_whole(&e, 0x07u, 0x41u) && e.instance == id);
    CHECK_EQ_U(select_on(0u, module, module_len), 0x9000u);
    /* Selected on the basic channel, the one an SCP80 command finds current: refused before anything is written (the runtime keeps a selected instance). */
    CHECK_EQ_U(delete_aid1(), 0x6985u);
    CHECK(aid1_entry(&e) && entry_whole(&e, 0x07u, 0x41u));
    basic_on_mf();
    CHECK(done_00(delete_aid1()));
    /* A contactless member of 'EF' (TS 102 226 v19 clause 8.2.1.3.2.8; GPC Amendment C v1.3 Table 11-2): '6A80', nothing made. */
    {
        static const uint8_t CL[3][9] = { { 0xC9u, 0x00u, 0xEFu, 0x05u, 0xA0u, 0x03u, 0x81u, 0x01u, 0x01u },
                                          { 0xC9u, 0x00u, 0xEFu, 0x05u, 0xA1u, 0x03u, 0x87u, 0x01u, 0x01u },
                                          { 0xC9u, 0x00u, 0xEFu, 0x05u, 0xB0u, 0x03u, 0x88u, 0x01u, 0x01u } };
        unsigned k;

        for (k = 0u; k < 3u; k++) {
            CHECK_EQ_U(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, CL[k], sizeof(CL[k])), 0x6A80u);
            CHECK(!aid1_entry(&e));
            CHECK_EQ_U(registry_update(&mno, NULL, 0u, NULL, 0u, NULL, 0u, &CL[k][2], 7u), 0x6A80u);
        }
    }
    printf("sd install, an applet: INSTALL made the instance with its entry ('CF', 'C8', 'C7', 'EA', '5F20', the associated domain) and its "
           "Toolkit Registry entry, DELETE refused while it is active on channel %u and done after, the place used again; contactless 'EF' "
           "members refused\n",
           (unsigned)ch);
}

/* The 'E3' of `answer` whose '4F' is `aid`: its value's place and length, or false. */
static bool status_entry(const uint8_t *aid, uint8_t aid_len, size_t *at, size_t *len)
{
    size_t i = 0u;

    while (i + 2u <= answer_len && answer[i] == 0xE3u) {
        size_t l = answer[i + 1u];
        size_t v = i + 2u;

        if (l == 0x81u) {
            l = answer[i + 2u];
            v = i + 3u;
        }
        if (v + l > answer_len) {
            return false;
        }
        if (l >= 2u + aid_len && answer[v] == 0x4Fu && answer[v + 1u] == aid_len && memcmp(&answer[v + 2u], aid, aid_len) == 0) {
            *at = v;
            *len = l;
            return true;
        }
        i = v + l;
    }
    return false;
}

/* Whether the 'E3' value at `at` of `len` octets holds the TLV `tlv` of `n` octets. */
static bool status_has(size_t at, size_t len, const uint8_t *tlv, size_t n)
{
    size_t i;

    for (i = 0u; i + n <= len; i++) {
        if (memcmp(&answer[at + i], tlv, n) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * GET STATUS P1 '40' lists the applet after the domains (GPCS v2.4 Table 11-36: '4F', '9F70', 'C5' by
 * default with TS 102 226 v19's 'EA' and its Menu Parameters, Table 8.3; 'CF', 'C4', 'CC' by tag list)
 * and SET STATUS locks it and back (clause 11.10.2.2, page 218): a LOCKED instance is not selectable,
 * locking it twice '69 85', P1 '60' with an applet's AID '6A86', an AID no one has '6A88'.
 */
static void test_applet_status(void)
{
    static const uint8_t ALL[] = { 0x4Fu, 0x00u };
    static const uint8_t LIST[] = { 0x4Fu, 0x00u, 0x5Cu, 0x04u, 0x4Fu, 0xCFu, 0xC4u, 0xCCu };
    static const uint8_t NOBODY[] = { 0xF0u, 0x01u, 0x02u, 0x03u, 0x04u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len = applet_params(params, 0x41u);
    urdos_applet_record e;
    uint8_t tlv[24];
    uint8_t tk = 0u;
    uint8_t item = 0u;
    size_t at = 0u;
    size_t len = 0u;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e));
    /* The menu entry the applet's install() would make with initMenuEntry (the toolkit's registry; the test applet makes none). */
    CHECK(urdos_toolkit_entry_of(&card, e.instance, &tk));
    test_work_begins();
    CHECK_EQ_U(urdos_tk_menu_set(&card, tk, false, &item, (const uint8_t *)"Menu", 4u, 0u, false, 0u, 0u), URDOS_TK_OK);
    test_work_ends();
    /* GET DATA '2F00' (GPCS v2.4 clause 11.3.3.1.4, Table 11-30): its '61' { '4F' } with the domain's applications. */
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0x2Fu, 0x00u, (const uint8_t[]){ 0x5Cu, 0x00u }, 2u), 0x9000u);
    tlv[0] = 0x61u;
    tlv[1] = (uint8_t)(2u + module_len);
    tlv[2] = 0x4Fu;
    tlv[3] = module_len;
    memcpy(&tlv[4], module, module_len);
    CHECK(status_has(0u, answer_len, tlv, 4u + module_len));
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x40u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(status_entry(module, module_len, &at, &len));
    CHECK(status_has(at, len, (const uint8_t[]){ 0x9Fu, 0x70u, 0x01u, 0x07u }, 4u));
    CHECK(status_has(at, len, (const uint8_t[]){ 0xC5u, 0x03u, 0x00u, 0x00u, 0x00u }, 5u));
    /* 'EA' { '80' position 1, the identifier, enabled }: INSTALL's position, initMenuEntry's entry. */
    CHECK(status_has(at, len, (const uint8_t[]){ 0xEAu, 0x05u, 0x80u, 0x03u, 0x01u, item, 0x01u }, 7u));
    test_work_begins();
    CHECK_EQ_U(urdos_tk_menu_enable(&card, tk, item, false), URDOS_TK_OK);
    test_work_ends();
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x40u, 0x02u, LIST, sizeof(LIST)), 0x9000u);
    CHECK(status_entry(module, module_len, &at, &len));
    CHECK(status_has(at, len, (const uint8_t[]){ 0xCFu, 0x01u, 0x41u }, 3u));
    tlv[0] = 0xC4u;
    tlv[1] = elf_len;
    memcpy(&tlv[2], elf, elf_len);
    CHECK(status_has(at, len, tlv, 2u + elf_len));
    tlv[0] = 0xCCu;
    tlv[1] = (uint8_t)sizeof(MNO_SD);
    memcpy(&tlv[2], MNO_SD, sizeof(MNO_SD));
    CHECK(status_has(at, len, tlv, 2u + sizeof(MNO_SD)));
    CHECK(!status_has(at, len, (const uint8_t[]){ 0x9Fu, 0x70u }, 2u));
    /* A disabled entry is listed as '00' ("regardless of the menu entry state"). */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x40u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(status_entry(module, module_len, &at, &len) && status_has(at, len, (const uint8_t[]){ 0x80u, 0x03u, 0x01u, item, 0x00u }, 5u));
    /*
     * Row A161: GET DATA 'FF1F' with the applet's '4F' (ETSI TS 123 048 v5.9.0 clause A.1.1.2.1): its menu item, position and
     * identifier, disabled or not; 'FF20' counts it (clause A.1.1.2.2).
     */
    tlv[0] = 0x4Fu;
    tlv[1] = module_len;
    memcpy(&tlv[2], module, module_len);
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0xFFu, 0x1Fu, tlv, 2u + module_len), 0x9000u);
    CHECK(answer_len == 2u && answer[0] == 0x01u && answer[1] == item);
    tlv[2] ^= 0x01u;
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0xFFu, 0x1Fu, tlv, 2u + module_len), 0x6A88u);
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0xFFu, 0x20u, NULL, 0u), 0x9000u);
    CHECK(answer_len == 3u && answer[2] == 0x01u);
    /*
     * A284: the applet in the deprecated format (GPCS v2.2.1 Table 11-35, page 157): its AID with the length,
     * SELECTABLE, the first privilege octet '00'; after the domains' entries, so the answer ends with it.
     */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x40u, 0x00u, ALL, sizeof(ALL)), 0x9000u);
    tlv[0] = module_len;
    memcpy(&tlv[1], module, module_len);
    tlv[1u + module_len] = 0x07u;
    tlv[2u + module_len] = 0x00u;
    CHECK(answer_len >= 3u + module_len && memcmp(&answer[answer_len - 3u - module_len], tlv, 3u + module_len) == 0);
    /* SET STATUS: LOCKED and back. */
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x40u, 0x80u, module, module_len), 0x9000u);
    CHECK(aid1_entry(&e) && e.life_cycle == 0x87u);
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x40u, 0x80u, module, module_len), 0x6985u);
    CHECK(select_on(0u, module, module_len) != 0x9000u);
    basic_on_mf();
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x40u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(status_entry(module, module_len, &at, &len) && status_has(at, len, (const uint8_t[]){ 0x9Fu, 0x70u, 0x01u, 0x87u }, 4u));
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x40u, 0x00u, module, module_len), 0x9000u);
    CHECK(aid1_entry(&e) && e.life_cycle == 0x07u);
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x40u, 0x00u, module, module_len), 0x6985u);
    CHECK_EQ_U(select_on(0u, module, module_len), 0x9000u);
    basic_on_mf();
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x60u, 0x80u, module, module_len), 0x6A86u);
    CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x40u, 0x80u, NOBODY, sizeof(NOBODY)), 0x6A88u);
    CHECK(aid1_entry(&e) && e.life_cycle == 0x07u);
    CHECK(done_00(delete_aid1()));
    printf("sd status, an applet: GET STATUS '40' lists it ('9F70', 'C5', 'EA' with its menu entry enabled and disabled; 'CF', 'C4', 'CC' "
           "by tag list); SET STATUS locks it (not selectable) and back\n");
}

/* [for install] then [for make selectable] with Card Reset, [for extradition], [for registry update], a hierarchy's DELETE. */
static void test_applet_roles(void)
{
    static const uint8_t C9_Y[] = { 0xC9u, 0x06u, 0x82u, 0x01u, 0x20u, 0x87u, 0x01u, 0x20u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len = applet_params(params, 0u);
    urdos_applet_record e;
    urdos_sd sd;
    uint8_t y;
    uint16_t id;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    CHECK(done_00(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e) && entry_whole(&e, 0x03u, 0u));
    id = e.instance;
    /* INSTALLED is not selectable (GPCS v2.4 Table 11-4). */
    CHECK_EQ_U(select_on(0u, module, module_len), 0x6A82u);
    /* [for make selectable] with Card Reset (CIC v2.1 clause 5.8.6.4): SELECTABLE, the privilege the ISD's no more, the basic channel's implicit selection. */
    CHECK(done_00(make_selectable(&mno, module, module_len, 0x04u, NULL, 0u)));
    CHECK(aid1_entry(&e) && e.life_cycle == 0x07u && (e.privileges[0] & 0x04u) != 0u && e.implicit_count == 1u && e.implicit[0] == 0x40u);
    CHECK(sd_of(MNO_SD, sizeof(MNO_SD), &sd) && (sd.privileges[0] & 0x04u) == 0u);
    CHECK_EQ_U(make_selectable(&mno, module, module_len, 0x00u, NULL, 0u), 0x6985u);
    CHECK_EQ_U(select_on(0u, module, module_len), 0x9000u);
    basic_on_mf();
    /* [for extradition] to a PERSONALIZED domain that accepts it ('82' '20'). */
    CHECK(done_00(install_sd(&mno, 0x0Cu, NEW_Y, sizeof(NEW_Y), (const uint8_t[]){ 0x80u }, 1u, C9_Y, sizeof(C9_Y))));
    y = index_of(NEW_Y, sizeof(NEW_Y));
    CHECK(y != 0xFFu);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, y, URDOS_SD_PERSONALIZED));
    test_work_ends();
    /*
     * A supplementary domain sees and sets an applet of its own hierarchy only (GPCS v2.4 clauses 11.4.2.3 and
     * 11.10.2.3): Y neither lists nor locks the MNO-SD's applet ('69 85'), and after the extradition it lists
     * it; the MNO-SD's SET STATUS P1 '60' of Y locks Y and its applet, and unlocks both (Table 11-86's note).
     */
    {
        static const uint8_t ALL[] = { 0x4Fu, 0x00u };
        urdos_sd_call ycall = call_of(URDOS_SD_BY_SCP80, y, false);
        size_t at = 0u;
        size_t len = 0u;
        unsigned sw = command(urdos_sd_get_status, &ycall, 0xF2u, 0x40u, 0x02u, ALL, sizeof(ALL));

        CHECK((sw == 0x9000u || sw == 0x6A88u) && !status_entry(module, module_len, &at, &len));
        CHECK_EQ_U(command(urdos_sd_set_status, &ycall, 0xF0u, 0x40u, 0x80u, module, module_len), 0x6985u);
        CHECK(done_00(extradite(&mno, NEW_Y, sizeof(NEW_Y), module, module_len)));
        CHECK_EQ_U(command(urdos_sd_get_status, &ycall, 0xF2u, 0x40u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
        CHECK(status_entry(module, module_len, &at, &len));
        CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x60u, 0x80u, NEW_Y, sizeof(NEW_Y)), 0x9000u);
        CHECK(aid1_entry(&e) && (e.life_cycle & 0x80u) != 0u && sd_of(NEW_Y, sizeof(NEW_Y), &sd) && (sd.life_cycle & 0x80u) != 0u);
        CHECK_EQ_U(command(urdos_sd_set_status, &mno, 0xF0u, 0x60u, 0x00u, NEW_Y, sizeof(NEW_Y)), 0x9000u);
        CHECK(aid1_entry(&e) && (e.life_cycle & 0x80u) == 0u && sd_of(NEW_Y, sizeof(NEW_Y), &sd) && (sd.life_cycle & 0x80u) == 0u);
    }
    CHECK(aid1_entry(&e) && e.sd_aid_len == sizeof(NEW_Y) && memcmp(e.sd_aid, NEW_Y, sizeof(NEW_Y)) == 0);
    /* [for registry update]: a 'CF' appended (Table 11-52), the rest of the entry as it was. */
    CHECK(done_00(registry_update(&mno, NULL, 0u, module, module_len, NULL, 0u, (const uint8_t[]){ 0xEFu, 0x03u, 0xCFu, 0x01u, 0x42u }, 5u)));
    CHECK(aid1_entry(&e) && e.implicit_count == 2u && e.implicit[0] == 0x40u && e.implicit[1] == 0x42u && e.system_len == sizeof(EA_VALUE) &&
          e.quota == 0x100u && e.instance == id);
    /* The domain with an applet associated is not deleted alone; its hierarchy takes the applet (GPCS v2.4 clause 9.5.4). */
    CHECK_EQ_U(delete_aid(&mno, 0x00u, NEW_Y, sizeof(NEW_Y)), 0x6985u);
    CHECK(done_00(delete_aid(&mno, 0x40u, NEW_Y, sizeof(NEW_Y))));
    CHECK(!aid1_entry(&e) && index_of(NEW_Y, sizeof(NEW_Y)) == 0xFFu);
    /* Card Reset at [for install and make selectable] without 'CF' (GPCS v2.4 clause 6.4.1, page 67): the basic channel's implicit selection kept as its 'CF'. */
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x04u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e) && e.implicit_count == 1u && e.implicit[0] == 0x40u && (e.privileges[0] & 0x04u) != 0u);
    printf("sd install, an applet: [for install], [for make selectable] with Card Reset, [for extradition], [for registry update] each in its entry, "
           "the hierarchy's DELETE taking it, Card Reset at [for install and make selectable]\n");
}

/* DELETE of a load file with its applet (P2 '80', GPCS v2.4 clause 9.5.3); without P2 '80' it is refused while the applet is there. */
static void test_applet_with_load_file(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len = applet_params(params, 0u);
    urdos_load_file_record f;
    urdos_applet_record e;
    uint8_t tk = 0u;
    uint16_t id;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e));
    id = e.instance;
    CHECK_EQ_U(delete_aid(&mno, 0x00u, elf, elf_len), 0x6985u);
    CHECK(entry_of(0u, PKG_OBJECTS, &f) && aid1_entry(&e));
    CHECK(done_00(delete_aid(&mno, 0x80u, elf, elf_len)));
    CHECK(!entry_of(0u, PKG_OBJECTS, &f));
    CHECK(!urdos_applet_rt_applet_at(&card, 0u, (uint8_t)((id - 1u) % URDOS_APPLET_INSTANCES_MAX), &e));
    CHECK(!urdos_toolkit_entry_of(&card, id, &tk));
    printf("sd install, an applet: DELETE of its load file refused while it is there, P2 '80' takes both\n");
}

/* TS 103 481 v16.6 6.5.3.1.2 (pages 80, 81): INSTALL [for load] with 'EF 0C C6 02 FF FF C7 02 FF FF C8 02 FF FF', LOAD, [for install and make selectable] with 'EA 0A 80 08 01 00 10 00 00 00 00 00', SELECT '90 00'. */
static void case_6_5_3_1_2(void)
{
    static const uint8_t EA[] = { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t d[48];
    uint8_t aid_len;
    size_t at = 0u;
    unsigned sw;

    card_with(TEST_ON_SLICE_PAGE);
    aid_len = package_aid(PKG_OBJECTS, aid);
    at = put_lv(d, at, aid, aid_len);
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    d[at++] = 0x0Eu;
    {
        static const uint8_t EF[] = { 0xEFu, 0x0Cu, 0xC6u, 0x02u, 0xFFu, 0xFFu, 0xC7u, 0x02u, 0xFFu, 0xFFu, 0xC8u, 0x02u, 0xFFu, 0xFFu };

        memcpy(&d[at], EF, sizeof(EF));
        at += sizeof(EF);
    }
    d[at++] = 0x00u;
    sw = command(urdos_sd_install, &mno, 0xE6u, 0x02u, 0x00u, d, at);
    if (sw != 0x9000u) {
        printf("  TS 103 481 6.5.3.1.2: step 1 INSTALL [for load] '%04X'\n", sw);
    }
    CHECK_EQ_U(sw, 0x9000u);
    urdos_sd_load_clear(&card);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    sw = install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, EA, sizeof(EA));
    if (!done_00(sw)) {
        printf("  TS 103 481 6.5.3.1.2: step 2 '%04X'\n", sw);
    }
    CHECK(done_00(sw));
    CHECK_EQ_U(select_on(0u, module, module_len), 0x9000u);
    basic_on_mf();
}

/* 6.5.3.2.3 to 6.5.3.2.5 (pages 82, 83): [for install] with the case's 'EA', [for make selectable], SELECT '90 00'. */
static void install_case(const char *name, const uint8_t *params, size_t params_len)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    unsigned sw;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    sw = install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, params, params_len);
    if (!done_00(sw)) {
        printf("  TS 103 481 %s: step 1 INSTALL [for install] '%04X'\n", name, sw);
    }
    CHECK(done_00(sw));
    sw = make_selectable(&mno, module, module_len, 0x00u, NULL, 0u);
    CHECK(done_00(sw));
    sw = select_on(0u, module, module_len);
    if (sw != 0x9000u) {
        printf("  TS 103 481 %s: step 2 SELECT '%04X'\n", name, sw);
    }
    CHECK_EQ_U(sw, 0x9000u);
    basic_on_mf();
}

static void case_6_5_3_2_3(void)
{
    /* 'EF 08 C8 02 FF FF C7 02 FF FF EA 11 80 0F 01 00 10 02 01 01 03 02 00 00 03 TAR008 00', TAR008 'B2 00 08' (test value). */
    uint8_t P[] = { 0xEFu, 0x08u, 0xC8u, 0x02u, 0xFFu, 0xFFu, 0xC7u, 0x02u, 0xFFu, 0xFFu, 0xEAu, 0x11u, 0x80u, 0x0Fu, 0x01u, 0x00u,
                           0x10u, 0x02u, 0x01u, 0x01u, 0x03u, 0x02u, 0x00u, 0x00u, 0x03u, 0xB2u, 0x00u, 0x08u, 0x00u };

    /*
     * 'C8' 'FF FF' asks for 65,535 octets the test card's profile heap does not have: CIC v2.1 clause 5.8.4.5 "If not,
     * '6A84'" (the case presumes a card with that much). With a quota within the heap's room the case runs as written.
     */
    card_with(TEST_ON_SLICE_PAGE);
    CHECK_EQ_U(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, P, sizeof(P)), 0x6A84u);
    P[4] = 0x01u;
    P[5] = 0x00u;
    install_case("6.5.3.2.3", P, sizeof(P));
}

static void case_6_5_3_2_4(void)
{
    static const uint8_t P[] = { 0xEAu, 0x10u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                 0x81u, 0x04u, 0x00u, 0x01u, 0xFFu, 0x00u };

    install_case("6.5.3.2.4", P, sizeof(P));
}

static void case_6_5_3_2_5(void)
{
    static const uint8_t P[] = { 0xEAu, 0x10u, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                                 0x82u, 0x04u, 0x00u, 0x01u, 0xFFu, 0x00u };

    install_case("6.5.3.2.5", P, sizeof(P));
}

/* 6.5.1.1 (page 79): AID1 installed with toolkit parameters, selected on a logical channel, the channel closed, DELETE '90 00' '00', SELECT '6X XX'. */
static void case_6_5_1_1(void)
{
    static const uint8_t OPEN[] = { 0x00u, 0x70u, 0x00u, 0x00u, 0x01u };
    uint8_t close[4] = { 0x00u, 0x70u, 0x80u, 0x00u };
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    static const uint8_t EA[] = { 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    unsigned sw;

    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, EA, sizeof(EA))));
    CHECK_EQ_U(card_apdu(0u, OPEN, sizeof(OPEN)), 0x9000u);
    close[3] = card_out[0];
    CHECK(close[3] >= 1u && close[3] <= 3u);
    if (close[3] < 1u || close[3] > 3u) {
        return;
    }
    CHECK_EQ_U(select_on(close[3], module, module_len), 0x9000u);
    CHECK_EQ_U(card_apdu(0u, close, sizeof(close)), 0x9000u);
    CHECK(done_00(delete_aid1()));
    sw = select_on(0u, module, module_len);
    CHECK((sw & 0xF000u) == 0x6000u);
}

/*
 * `what` 0: INSTALL [for install and make selectable] of AID1 with applet_params (its entry, its registry part, its
 * Toolkit Registry entry); 1: DELETE of it. After a cut at every flash operation in three styles the card starts and the
 * instance is there whole (entry_whole) or not at all (no entry, no Toolkit Registry entry), and the command goes through
 * after where it is not done.
 */
static void test_power_applet(test_backing backing, unsigned what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const char *const NAMES[2] = { "INSTALL of an applet", "DELETE of an applet" };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len = applet_params(params, 0x41u);
    uint8_t d[160];
    size_t len;
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;
    bool kept = false;
    uint16_t id = fx_instance_first(0u);

    card_with(backing);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    if (what == 1u) {
        CHECK(done_00(install_aid1(0x0Cu, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give();
    if (what == 0u) {
        len = for_install_data(d, elf, elf_len, module, module_len, module, module_len, (const uint8_t[]){ 0x00u }, 1u, params, params_len, 0u);
    } else {
        d[0] = 0x4Fu;
        d[1] = module_len;
        memcpy(&d[2], module, module_len);
        len = 2u + module_len;
    }
    card_flash.ops = 0u;
    CHECK_EQ_U(command_quiet(what == 0u ? urdos_sd_install : urdos_sd_delete, &mno, what == 0u ? 0xE6u : 0xE4u, what == 0u ? 0x0Cu : 0x00u, 0x00u, d,
                             len, &kept),
               0x9000u);
    CHECK(kept);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        urdos_applet_record e;
        uint8_t tk = 0u;
        bool there;
        bool whole;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)command_quiet(what == 0u ? urdos_sd_install : urdos_sd_delete, &mno, what == 0u ? 0xE6u : 0xE4u, what == 0u ? 0x0Cu : 0x00u, 0x00u, d, len,
                            &kept);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  sd install, %s, %s: after a cut at operation %lu (style %u) the card does not start\n", test_backing_name(backing), NAMES[what],
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        place_give();
        there = aid1_entry(&e);
        whole = there ? entry_whole(&e, 0x07u, 0x41u) : !urdos_toolkit_entry_of(&card, id, &tk);
        if (!whole) {
            printf("  sd install, %s, %s: after a cut at operation %lu (style %u) the applet is there in part\n", test_backing_name(backing), NAMES[what],
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
        }
        CHECK(whole);
        if (there == (what == 0u)) {
            after++;
        } else {
            before++;
            if (!done_00(command(what == 0u ? urdos_sd_install : urdos_sd_delete, &mno, what == 0u ? 0xE6u : 0xE4u, what == 0u ? 0x0Cu : 0x00u, 0x00u, d,
                                 len))) {
                CHECK(false);
                printf("  sd install, %s, %s: after a cut at operation %lu (style %u) the command does not go through again\n",
                       test_backing_name(backing), NAMES[what], (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    printf("sd install, %s, %s: the power cut at each of %lu flash operations in 3 styles: %u times not done (and done whole after), %u times done whole\n",
           test_backing_name(backing), NAMES[what], total, before, after);
}

/* A compact command session of the MNO-SD at TAR '00 00 00' with an answer of at most `cap` octets (its response room cap - 8). */
static void compact_session(const char *hex, uint8_t *reply, uint16_t cap, uint16_t *reply_len)
{
    static const uint8_t COMPACT_TAR[3] = { 0x00u, 0x00u, 0x00u };
    uint8_t message[64];
    size_t n = hex_bytes(hex, message, sizeof(message));
    urdos_rfm_receiver r;

    memset(&r, 0, sizeof(r));
    CHECK(urdos_rfm_domain_receiver_find(card.fs, COMPACT_TAR, &r));
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kic = 0x22u;
    card.ota.packet_kid = 0x22u;
    *reply_len = 0u;
    test_work_begins();
    r.base.process(&r.base, &card, message, (uint16_t)n, reply, cap, reply_len);
    test_work_ends();
}

/*
 * A284: the test's own reading of a TLV listing (GPCS v2.4 Table 11-36) into the deprecated format of GPCS
 * v2.2.1 Tables 11-35 and 11-37 (pages 157 and 158), so that the two formats of one registry are held to
 * each other: per 'E3', the AID's length and the AID ('4F'), the life cycle ('9F70'), the first octet of
 * 'C5' or '00' without one, and with `modules` the number of '84' and each module's AID with its length.
 * Its length, 0 when the input is no such listing (one-octet lengths only, as these entries have).
 */
static size_t tlv_to_flat(const uint8_t *in, size_t len, bool modules, uint8_t *flat_out, size_t cap)
{
    size_t at = 0u;
    size_t o = 0u;

    while (at < len) {
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;
        uint8_t lcs = 0u;
        uint8_t privileges = 0u;
        const uint8_t *mods[8];
        uint8_t mods_len[8];
        unsigned n_mods = 0u;
        size_t end;
        size_t i;
        unsigned m;

        if (in[at] != 0xE3u || at + 2u > len || in[at + 1u] >= 0x80u || at + 2u + in[at + 1u] > len) {
            return 0u;
        }
        end = at + 2u + in[at + 1u];
        i = at + 2u;
        while (i < end) {
            unsigned tag = in[i++];
            uint8_t l;

            if ((tag & 0x1Fu) == 0x1Fu) {
                if (i >= end) {
                    return 0u;
                }
                tag = (tag << 8) | in[i++];
            }
            if (i >= end || in[i] >= 0x80u || i + 1u + in[i] > end) {
                return 0u;
            }
            l = in[i++];
            if (tag == 0x4Fu) {
                aid = &in[i];
                aid_len = l;
            } else if (tag == 0x9F70u && l == 1u) {
                lcs = in[i];
            } else if (tag == 0xC5u && l > 0u) {
                privileges = in[i];
            } else if (tag == 0x84u) {
                if (n_mods >= 8u) {
                    return 0u;
                }
                mods[n_mods] = &in[i];
                mods_len[n_mods++] = l;
            }
            i += l;
        }
        if (aid == NULL || o + 3u + aid_len + (modules ? 1u : 0u) > cap) {
            return 0u;
        }
        flat_out[o++] = aid_len;
        memcpy(&flat_out[o], aid, aid_len);
        o += aid_len;
        flat_out[o++] = lcs;
        flat_out[o++] = privileges;
        if (modules) {
            flat_out[o++] = (uint8_t)n_mods;
            for (m = 0u; m < n_mods; m++) {
                if (o + 1u + mods_len[m] > cap) {
                    return 0u;
                }
                flat_out[o++] = mods_len[m];
                memcpy(&flat_out[o], mods[m], mods_len[m]);
                o += mods_len[m];
            }
        }
        at = end;
    }
    return o;
}

/*
 * A284: GET STATUS with P2 b2 clear (GPCS v2.2.1 clause 11.4.2.2, Table 11-33, page 156; CIC v2.1 clause 5.6.2.2,
 * page 46), on a card with two load files: each P1 kind in both formats, the deprecated one held to the TLV one by
 * tlv_to_flat; P1 '10' with its modules (Table 11-37), '20' without; the load files paged ('63 10', then '01').
 */
static void test_get_status_deprecated(void)
{
    static const uint8_t ALL[] = { 0x4Fu, 0x00u };
    static const uint8_t P1S[] = { 0x80u, 0x40u, 0x20u, 0x10u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP03, MNO, false);
    static uint8_t tlv[URDOS_RESPONSE_MAX];
    static uint8_t flat[URDOS_RESPONSE_MAX];
    size_t flat_len;
    size_t first;
    size_t k;

    through = 0u;
    card_with(TEST_ON_SLICE_PAGE);
    CHECK_EQ_U(load_package(&mno, PKG_OBJECTS), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB), 0x9000u);
    for (k = 0u; k < sizeof(P1S); k++) {
        uint16_t tlv_len;
        bool modules = P1S[k] == 0x10u;

        CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, P1S[k], 0x02u, ALL, sizeof(ALL)), 0x9000u);
        memcpy(tlv, answer, answer_len);
        tlv_len = answer_len;
        flat_len = tlv_to_flat(tlv, tlv_len, modules, flat, sizeof(flat));
        CHECK(flat_len > 0u);
        CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, P1S[k], 0x00u, ALL, sizeof(ALL)), 0x9000u);
        CHECK(answer_len == flat_len && memcmp(answer, flat, flat_len) == 0);
    }
    /* Two load files, each with a module: '10' lists the modules, '20' does not. */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    memcpy(tlv, answer, answer_len);
    flat_len = tlv_to_flat(tlv, answer_len, true, flat, sizeof(flat));
    CHECK(flat_len > 0u && flat[0] >= 5u);
    first = 1u + flat[0] + 3u;
    CHECK(first < flat_len && flat[first - 1u] >= 1u);
    {
        size_t m;

        for (m = 0u; m < flat[first - 1u] && first < flat_len; m++) {
            first += 1u + flat[first];
        }
    }
    CHECK(first < flat_len);
    /* The first load file alone in its room: '63 10'; '01' the second; '01' again '6A86'; '03' after '00' '6A86'. */
    mno.response_room = (uint16_t)first;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x00u, ALL, sizeof(ALL)), 0x6310u);
    CHECK(answer_len == first && memcmp(answer, flat, first) == 0);
    mno.response_room = URDOS_RESPONSE_MAX;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x01u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(answer_len == flat_len - first && memcmp(answer, &flat[first], flat_len - first) == 0);
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x01u, ALL, sizeof(ALL)), 0x6A86u);
    mno.response_room = (uint16_t)first;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x00u, ALL, sizeof(ALL)), 0x6310u);
    mno.response_room = URDOS_RESPONSE_MAX;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x03u, ALL, sizeof(ALL)), 0x6A86u);
    /* A module that does not fit the room of its load file: the entry is whole or not there ('64 00'). */
    mno.response_room = (uint16_t)(first - 1u);
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x00u, ALL, sizeof(ALL)), 0x6400u);
    /* Room for the four fields alone, not the count of modules after them: '64 00' as well. */
    mno.response_room = (uint16_t)(3u + flat[0]);
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x00u, ALL, sizeof(ALL)), 0x6400u);
    /*
     * The second load file, the library, has no module: its entry is the four fields and a count '00'; in a room of the four
     * fields alone after '63 10', '01' answers '64 00' (the count does not fit).
     */
    CHECK(flat_len > first + 3u && flat_len == first + 3u + flat[first] + 1u && flat[flat_len - 1u] == 0x00u);
    mno.response_room = (uint16_t)first;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x00u, ALL, sizeof(ALL)), 0x6310u);
    mno.response_room = (uint16_t)(flat_len - first - 1u);
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x01u, ALL, sizeof(ALL)), 0x6400u);
    mno.response_room = (uint16_t)(3u + flat[0]);
    /* '20' in that room: the load file without its modules fits, '63 10' with it. */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x20u, 0x00u, ALL, sizeof(ALL)), 0x6310u);
    CHECK(answer_len == 3u + flat[0] && memcmp(answer, flat, 2u + flat[0]) == 0 && answer[2u + flat[0]] == 0x00u);
    mno.response_room = URDOS_RESPONSE_MAX;
    /* Several subsets with the load files: the domains' part, then the load files with their modules ('F0'). */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xC0u, 0x00u, ALL, sizeof(ALL)), 0x9000u);
    memcpy(tlv, answer, answer_len);
    first = answer_len;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xF0u, 0x00u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(answer_len == first + flat_len && memcmp(answer, tlv, first) == 0 && memcmp(&answer[first], flat, flat_len) == 0);
    /*
     * The card's own route over SCP80 (TS 102 226 v19 clause 8.2.1.6.0, as test_get_status_parts for the TLV format): '00' in
     * a compact packet whose room ends after the domains, '63 10' with them; '01' in the next packet, the load files.
     */
    {
        static uint8_t reply[URDOS_OTA_ANSWER_MAX];
        uint16_t reply_len = 0u;

        compact_session("80F2F000024F00" "00C0000000", reply, (uint16_t)(first + 8u), &reply_len);
        CHECK(reply_len == 3u + first && reply[0] == 2u && reply[1] == 0x63u && reply[2] == 0x10u && memcmp(&reply[3], tlv, first) == 0);
        compact_session("80F2F001024F00" "00C0000000", reply, sizeof(reply), &reply_len);
        CHECK(reply_len == 3u + flat_len && reply[0] == 2u && reply[1] == 0x90u && reply[2] == 0x00u && memcmp(&reply[3], flat, flat_len) == 0);
        /* '03' after a '00' that answered '63 10': '6A 86' on this route too. */
        compact_session("80F2F000024F00" "00C0000000", reply, (uint16_t)(first + 8u), &reply_len);
        CHECK(reply_len == 3u + first && reply[1] == 0x63u && reply[2] == 0x10u);
        compact_session("80F2F003024F00", reply, sizeof(reply), &reply_len);
        CHECK(reply_len == 3u && reply[0] == 1u && reply[1] == 0x6Au && reply[2] == 0x86u);
    }
}

/*
 * Row A163: TS 102 226 v19 clause 8.2.1.6.0 (page 33): "combinations of the P1 parameter, i.e. setting more than one
 * bit of b5 to b8, may be supported" (core/src/sd_status.c several(), A53), here with a load file on the card: the
 * ISD, the applications and domains, then the load files, in the order of GPCS v2.4 Table 11-33, each entry once; a
 * page break between the applications and the load files ('63 10', the next occurrence P2 '03' gives the load
 * files); '10' with '20' one subset; and over SCP80, in the compact format the context of GET STATUS kept across
 * command sessions "as long as more output data related to the initial GET STATUS command is available" (page 33),
 * the warning with the data of the GET RESPONSE; in the expanded format the next occurrence in the same script.
 */
static void test_get_status_parts(void)
{
    static const uint8_t ALL[] = { 0x4Fu, 0x00u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    static uint8_t parts[2][URDOS_RESPONSE_MAX];
    uint16_t parts_len[2];
    static uint8_t reply[URDOS_OTA_ANSWER_MAX];
    uint16_t reply_len = 0u;
    unsigned p1;

    through = 0u;
    card_with(TEST_ON_SLICE_PAGE);
    CHECK_EQ_U(load_package(&mno, PKG_OBJECTS), 0x9000u);
    /* The parts alone: ISD with the applications ('C0'), the load files ('20'). */
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xC0u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    memcpy(parts[0], answer, answer_len);
    parts_len[0] = answer_len;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x20u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    memcpy(parts[1], answer, answer_len);
    parts_len[1] = answer_len;
    CHECK(parts_len[1] > 0u && parts[1][0] == 0xE3u && parts_len[0] + parts_len[1] <= URDOS_RESPONSE_MAX);
    /* All of them, in Table 11-33's order, each once; '30' and 'F0': the load files and modules as one subset. */
    for (p1 = 0xE0u; p1 <= 0xF0u; p1 += 0x10u) {
        CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, (uint8_t)p1, 0x02u, ALL, sizeof(ALL)), 0x9000u);
        CHECK(answer_len >= parts_len[0] && memcmp(answer, parts[0], parts_len[0]) == 0);
        if (p1 == 0xE0u) {
            CHECK(answer_len == parts_len[0] + parts_len[1] && memcmp(&answer[parts_len[0]], parts[1], parts_len[1]) == 0);
        }
    }
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x10u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
    {
        uint8_t modules[URDOS_RESPONSE_MAX];
        uint16_t modules_len = answer_len;

        memcpy(modules, answer, answer_len);
        CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0x30u, 0x02u, ALL, sizeof(ALL)), 0x9000u);
        CHECK(answer_len == modules_len && memcmp(answer, modules, modules_len) == 0);
    }
    /* A page that ends where the applications end: '63 10' with them; the next occurrence gives the load files. */
    mno.response_room = parts_len[0];
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xE0u, 0x02u, ALL, sizeof(ALL)), 0x6310u);
    CHECK(answer_len == parts_len[0] && memcmp(answer, parts[0], parts_len[0]) == 0);
    mno.response_room = URDOS_RESPONSE_MAX;
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xE0u, 0x03u, ALL, sizeof(ALL)), 0x9000u);
    CHECK(answer_len == parts_len[1] && memcmp(answer, parts[1], parts_len[1]) == 0);
    CHECK_EQ_U(command(urdos_sd_get_status, &mno, 0xF2u, 0xE0u, 0x03u, ALL, sizeof(ALL)), 0x6A86u);

    /* Compact, two packets: the first's room ends after the applications, the second asks for the next occurrence. */
    compact_session("80F2E002024F00" "00C0000000", reply, (uint16_t)(parts_len[0] + 8u), &reply_len);
    CHECK(reply_len == 3u + parts_len[0] && reply[0] == 2u && reply[1] == 0x63u && reply[2] == 0x10u &&
          memcmp(&reply[3], parts[0], parts_len[0]) == 0);
    compact_session("80F2E003024F00" "00C0000000", reply, sizeof(reply), &reply_len);
    CHECK(reply_len == 3u + parts_len[1] && reply[0] == 2u && reply[1] == 0x90u && reply[2] == 0x00u &&
          memcmp(&reply[3], parts[1], parts_len[1]) == 0);
    /* GET STATUS the last command: '61 xx', its data lost with the session, the listing goes on in the next packet. */
    compact_session("80F2E002024F00", reply, (uint16_t)(parts_len[0] + 8u), &reply_len);
    CHECK(reply_len == 3u && reply[0] == 1u && reply[1] == 0x61u && reply[2] == (uint8_t)parts_len[0]);
    compact_session("80F2E003024F00" "00C0000000", reply, sizeof(reply), &reply_len);
    CHECK(reply_len == 3u + parts_len[1] && reply[1] == 0x90u && memcmp(&reply[3], parts[1], parts_len[1]) == 0);
    /* Another command of the domain between them ends the listing (GPCS v2.4 clause 11.4.2.2): the next is '6A 86'. */
    compact_session("80F2E002024F00" "00C0000000", reply, (uint16_t)(parts_len[0] + 8u), &reply_len);
    CHECK(reply_len > 3u && reply[1] == 0x63u);
    compact_session("80CA00E000", reply, sizeof(reply), &reply_len);
    compact_session("80F2E003024F00", reply, sizeof(reply), &reply_len);
    CHECK(reply_len == 3u && reply[0] == 1u && reply[1] == 0x6Au && reply[2] == 0x86u);
    /* Expanded: both occurrences in one script, each with its R-APDU, '63 10' then '90 00'. */
    {
        static const uint8_t EXPANDED_TAR[3] = { 0xB2u, 0x01u, 0x00u };
        static const uint8_t script[] = { 0xAAu, 0x14u, 0x22u, 0x08u, 0x80u, 0xF2u, 0xE0u, 0x02u, 0x02u, 0x4Fu, 0x00u, 0x00u,
                                          0x22u, 0x08u, 0x80u, 0xF2u, 0xE0u, 0x03u, 0x02u, 0x4Fu, 0x00u, 0x00u };
        urdos_rfm_receiver r;
        size_t at;

        memset(&r, 0, sizeof(r));
        CHECK(urdos_rfm_domain_receiver_find(card.fs, EXPANDED_TAR, &r));
        test_work_begins();
        r.base.process(&r.base, &card, script, sizeof(script), reply, sizeof(reply), &reply_len);
        test_work_ends();
        /*
         * A room of 256 takes the whole listing: the first R-APDU carries the three parts and '90 00', the next occurrence
         * after it is '6A 86' and ends the script (2 commands).
         */
        at = (reply[1] == 0x82u) ? 4u : ((reply[1] == 0x81u) ? 3u : 2u);
        CHECK(reply_len > at + 3u && reply[at + 2u] == 2u);
        at += 3u;
        CHECK(reply[at] == 0x23u && reply[at + 1u] == 0x81u && reply[at + 2u] == (uint8_t)(parts_len[0] + parts_len[1] + 2u));
        at += 3u;
        CHECK(memcmp(&reply[at], parts[0], parts_len[0]) == 0 && memcmp(&reply[at + parts_len[0]], parts[1], parts_len[1]) == 0);
        at += (size_t)parts_len[0] + parts_len[1];
        CHECK(reply[at] == 0x90u && reply[at + 1u] == 0x00u);
        if (!(reply_len == at + 6u && reply[at + 2u] == 0x23u && reply[at + 4u] == 0x6Au && reply[at + 5u] == 0x86u)) {
            size_t i;

            printf("  expanded GET STATUS: %u octets, from %u:", (unsigned)reply_len, (unsigned)at);
            for (i = at; i < reply_len; i++) {
                printf(" %02X", reply[i]);
            }
            printf("\n");
        }
        CHECK(reply_len == at + 6u && reply[at + 2u] == 0x23u && reply[at + 4u] == 0x6Au && reply[at + 5u] == 0x86u);
    }
}

/*
 * A232: TS 102 226 v19 clauses 8.2.1.3.0 and 8.2.1.0 (pages 24, 23): "When using the Compact
 * Remote Application data format, the context established by INSTALL [for load] shall be
 * saved across command sessions until the last LOAD command" (test_in_sessions loads a
 * package a block per packet), and "this session context shall be deleted upon card reset".
 */
static void test_session_context_reset(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t d[32];
    uint8_t aid_len;

    through = 1u;
    card_with(TEST_ON_SLICE_PAGE);
    aid_len = package_aid(PKG_FWLIB, aid);
    d[0] = aid_len;
    memcpy(&d[1], aid, aid_len);
    memset(&d[1u + aid_len], 0, 4u);
    CHECK(done_00(command(urdos_sd_install, &mno, 0xE6u, 0x02u, 0x00u, d, 1u + aid_len + 4u)));
    CHECK(card.load.active);
    CHECK(power_cycle());
    CHECK(!card.load.active);
    through = 0u;
}

/*
 * A232: the cases above that send the MNO-SD's commands over SCP80, again through its command session in the
 * compact and the expanded format: every role of INSTALL a domain or an applet takes, LOAD, DELETE of each kind,
 * and TS 103 481 v16.6 6.5.1.1 and 6.5.3 as test_sd_install runs them; each command a secured packet's message.
 */
static void test_in_sessions(void)
{
    for (through = 1u; through <= 2u; through++) {
        test_install_domain();
        test_install_roles();
        test_install_applet();
        case_6_5_3_1_1();
        case_6_5_3_2_9();
        case_6_5_3_2_11();
        case_6_5_3_2_12();
        case_6_5_3_2_14();
        case_6_5_3_2_24();
        test_delete_key();
        test_delete_content();
        test_delete_hierarchy();
        test_applet_life();
        test_applet_status();
        test_applet_roles();
        test_applet_with_load_file();
        case_6_5_1_1();
        case_6_5_3_1_2();
        case_6_5_3_2_3();
        case_6_5_3_2_4();
        case_6_5_3_2_5();
        /*
         * What went through: DELETE, SET STATUS, INSTALL, LOAD, GET STATUS and GET DATA as a case 4 command ('2F 00') of
         * Table 8.1; INSTALL [for load] '02', [for install] '04', [for make selectable] '08', [for install and make
         * selectable] '0C', [for extradition] '10', [for registry update] '40' (GPCS v2.4 Table 11-41).
         */
        CHECK((through_rows[through] & (1u << URDOS_RAM_DELETE)) != 0u && (through_rows[through] & (1u << URDOS_RAM_INSTALL)) != 0u &&
              (through_rows[through] & (1u << URDOS_RAM_LOAD)) != 0u && (through_rows[through] & (1u << URDOS_RAM_GET_STATUS)) != 0u &&
              (through_rows[through] & (1u << URDOS_RAM_SET_STATUS)) != 0u &&
              (through_rows[through] & (1u << URDOS_RAM_GET_DATA_CASE_4)) != 0u);
        CHECK(through_roles[through][0x02u] > 0u && through_roles[through][0x04u] > 0u && through_roles[through][0x08u] > 0u &&
              through_roles[through][0x0Cu] > 0u && through_roles[through][0x10u] > 0u && through_roles[through][0x40u] > 0u);
        printf("sd install through the MNO-SD's command session (%s format): %u commands, rows mask %03X, INSTALL roles 02:%u 04:%u 08:%u 0C:%u 10:%u 20:%u 40:%u\n",
               (through == 1u) ? "compact" : "expanded", through_count[through], through_rows[through], through_roles[through][0x02u],
               through_roles[through][0x04u], through_roles[through][0x08u], through_roles[through][0x0Cu], through_roles[through][0x10u],
               through_roles[through][0x20u], through_roles[through][0x40u]);
    }
    through = 0u;
}

/*
 * ---- Card Reset kept when the runtime refuses the instance ----
 *
 * core/src/sd_install.c install_applet has the MNO-SD give Card Reset up (isd_gives_card_reset) before
 * urdos_applet_rt_install is called. Whatever the runtime answers but OK, the MNO-SD holds Card Reset after the command
 * as before it, and no instance is left. The reference profile's MNO-SD has '82 DC 00', without Card Reset, so that
 * nothing would be given up: each case gives it Card Reset first.
 */

/* The card's toolkit store, and the stand-in each case that needs one puts in its place for one INSTALL. */
static const urdos_tk_store *f22_store;
static urdos_tk_store f22_stand_in;

/* STORAGE: the storage refuses the instance's Toolkit Registry record ("false dooms it", urdos/toolkit.h). */
static bool f22_refused_write(void *ctx, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len)
{
    (void)ctx;
    (void)entry;
    (void)at;
    (void)data;
    (void)len;
    return false;
}

static bool mno_holds_card_reset(void)
{
    urdos_sd sd;

    return urdos_sd_read(card.fs, MNO, &sd) && (sd.privileges[0] & 0x04u) != 0u;
}

/* "The Card Reset privilege is by default assigned to the Issuer Security Domain" (GPCS v2.4 clause 6.6.2): in a transaction of its own. */
static void mno_given_card_reset(void)
{
    urdos_sd sd;

    test_work_begins();
    CHECK(urdos_sd_read(card.fs, MNO, &sd));
    sd.privileges[0] = (uint8_t)(sd.privileges[0] | 0x04u);
    CHECK(urdos_sd_write(card.fs, MNO, &sd));
    test_work_ends();
    CHECK(mno_holds_card_reset());
}

/* INSTALL [for install and make selectable] with Card Reset ('04'), in the command's transaction as core/src/card.c keeps it. */
static unsigned install_card_reset(const uint8_t *elf, uint8_t elf_len, const uint8_t *module, uint8_t module_len, const uint8_t *aid, uint8_t aid_len,
                                   const uint8_t *params, size_t params_len, bool *kept)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t d[255];
    size_t len = for_install_data(d, elf, elf_len, module, module_len, aid, aid_len, (const uint8_t[]){ 0x04u }, 1u, params, params_len, 0u);

    return command_quiet(urdos_sd_install, &mno, 0xE6u, 0x0Cu, 0x00u, d, len, kept);
}

static void test_card_reset_kept(void)
{
    /* TS 103 481 v16.6 6.5.3.2.4's toolkit parameters (as test_install_applet's GOOD), and two the runtime alone refuses. */
    static const uint8_t TK_GOOD[] = { 0xC9u, 0x00u, 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    /* A menu text of 33 (URDOS_TK_MENU_TEXT_MAX is 32): past the card's bounds, URDOS_TK_PARAMS_MEMORY, the runtime's FULL. */
    static const uint8_t TK_TEXT_33[] = { 0xC9u, 0x00u, 0xEAu, 0x0Au, 0x80u, 0x08u, 0x01u, 0x00u, 0x21u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    /* No Maximum number of services: system_checked takes it as absent, the runtime's reader SHORT, BAD_PARAMETERS. */
    static const uint8_t TK_NO_SERVICES[] = { 0xC9u, 0x00u, 0xEAu, 0x09u, 0x80u, 0x07u, 0x01u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    static const uint8_t C9[] = { 0xC9u, 0x00u };
    /*
     * Four of the runtime's eight refusals. UNKNOWN_MODULE, NOT_BUILT and FAULT come from inside a runtime and are not
     * among them, nor is AID_IN_USE: the runtime finds an instance AID the
     * domain's check (urdos_sd_aid_taken) does not only in the ISD-A's space (the runtime's own check), and on
     * this card a LOAD of PKG_OBJECTS through the ISD-A answers '6A84', also with the ISD-A's package area made
     * URDOS_LOAD_FILE_AREA_ROOM units. Each answers its status word and the command's transaction does not hold:
     * the handler doomed it. REFUSED and FULL without Card Reset hold.
     */
    enum { FULL, BAD_PARAMETERS, REFUSED, STORAGE, CASES };
    static const struct {
        const char *what;
        unsigned sw;
    } R[CASES] = {
        { "FULL", 0x6A84u },
        { "BAD_PARAMETERS", 0x6A80u },
        { "REFUSED", 0x6985u },
        { "STORAGE", 0x6581u },
    };
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    urdos_applet_record e;
    unsigned c;
    unsigned sw;
    bool kept;

    for (c = 0u; c < (unsigned)CASES; c++) {
        const uint8_t *params = C9;
        size_t params_len = sizeof(C9);
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;

        card_with(TEST_ON_SLICE_PAGE);
        if (!module_loaded(elf, &elf_len, module, &module_len)) {
            CHECK(false);
            return;
        }
        aid = module;
        aid_len = module_len;
        mno_given_card_reset();
        f22_store = card.toolkit.store;
        CHECK(f22_store != NULL);
        if (f22_store == NULL) {
            return;
        }
        f22_stand_in = *f22_store;
        switch (c) {
        case FULL:
            params = TK_TEXT_33;
            params_len = sizeof(TK_TEXT_33);
            break;
        case BAD_PARAMETERS:
            params = TK_NO_SERVICES;
            params_len = sizeof(TK_NO_SERVICES);
            break;
        case REFUSED:
            /* The test applet registers under its module's AID: register() throws for another instance AID. */
            aid = APPLET_1;
            aid_len = sizeof(APPLET_1);
            break;
        case STORAGE:
            params = TK_GOOD;
            params_len = sizeof(TK_GOOD);
            f22_stand_in.write = f22_refused_write;
            card.toolkit.store = &f22_stand_in;
            break;
        default:
            break;
        }
        kept = true;
        sw = install_card_reset(elf, elf_len, module, module_len, aid, aid_len, params, params_len, &kept);
        if (sw != R[c].sw || kept || !mno_holds_card_reset()) {
            printf("  sd install, Card Reset and the runtime's %s: '%04X' (expected '%04X'), transaction %s, the MNO-SD %s Card Reset\n", R[c].what, sw,
                   R[c].sw, kept ? "kept" : "not kept", mno_holds_card_reset() ? "holds" : "lost");
        }
        CHECK_EQ_U(sw, R[c].sw);
        CHECK(!kept);
        CHECK(mno_holds_card_reset());
        CHECK(!aid1_entry(&e));
        /* What each case changed, put back. */
        card.toolkit.store = f22_store;
    }
    /* REFUSED and FULL of an instance without Card Reset: nothing was given up, and the command's transaction holds. */
    for (c = 0u; c < 2u; c++) {
        urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
        uint8_t d[255];
        size_t len;

        card_with(TEST_ON_SLICE_PAGE);
        CHECK(module_loaded(elf, &elf_len, module, &module_len));
        mno_given_card_reset();
        len = (c == 0u) ? for_install_data(d, elf, elf_len, module, module_len, APPLET_1, sizeof(APPLET_1), (const uint8_t[]){ 0x00u }, 1u, C9, sizeof(C9), 0u)
                        : for_install_data(d, elf, elf_len, module, module_len, module, module_len, (const uint8_t[]){ 0x00u }, 1u, TK_TEXT_33,
                                           sizeof(TK_TEXT_33), 0u);
        kept = false;
        CHECK_EQ_U(command_quiet(urdos_sd_install, &mno, 0xE6u, 0x0Cu, 0x00u, d, len, &kept), (c == 0u) ? 0x6985u : 0x6A84u);
        CHECK(kept && mno_holds_card_reset() && !aid1_entry(&e));
    }
    /* The same INSTALL that goes through: the privilege moves from the MNO-SD to the instance, the basic channel's implicit one. */
    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    mno_given_card_reset();
    kept = false;
    sw = install_card_reset(elf, elf_len, module, module_len, module, module_len, TK_GOOD, sizeof(TK_GOOD), &kept);
    CHECK(sw == 0x9000u && kept);
    CHECK(!mno_holds_card_reset());
    CHECK(aid1_entry(&e) && (e.privileges[0] & 0x04u) != 0u && e.implicit_count == 1u && e.implicit[0] == 0x40u);
    printf("sd install, Card Reset: the MNO-SD holds it after the runtime's UNKNOWN_MODULE, FULL, BAD_PARAMETERS, NOT_BUILT, "
           "REFUSED, STORAGE and FAULT, the command's transaction not held (REFUSED and FULL without Card Reset held); an INSTALL that goes through "
           "moves it\n");
}

/*
 * ---- Card Reset kept by INSTALL of a domain and by [for make selectable] ----
 *
 * install_domain and make_selectable have the MNO-SD give Card Reset up (isd_gives_card_reset) before they write. A refusal
 * that needs no write is asked before it: no room for the domain's three objects ('6A84'), the domain's install
 * parameters that do not read ('6581'), a domain's or an applet's implicit selections past their maximum ('6A84'); the
 * command's transaction then holds and nothing was given up. A refusal after it, the file system's URDOS_FS_ERR_FULL of
 * urdos_sd_create (the storage's owner promising no more octets), dooms the transaction when Card Reset was asked for.
 * Each case gives the reference MNO-SD Card Reset first, as test_card_reset_kept does.
 */
static bool f23_no_room(void *ctx, uint32_t octets)
{
    (void)ctx;
    (void)octets;
    return false;
}

/* INSTALL [for install and make selectable] of a domain with privileges `priv`, its 'C9' empty, in a command's transaction. */
static unsigned f23_install_domain(const uint8_t *aid, size_t aid_len, const uint8_t *priv, size_t priv_len, bool *kept)
{
    static const uint8_t C9[] = { 0xC9u, 0x00u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t d[255];
    size_t len = for_install_data(d, SD_ELF, sizeof(SD_ELF), SD_MODULE, sizeof(SD_MODULE), aid, aid_len, priv, priv_len, C9, sizeof(C9), 0u);

    return command_quiet(urdos_sd_install, &mno, 0xE6u, 0x0Cu, 0x00u, d, len, kept);
}

/* INSTALL [for make selectable] with Card Reset ('04'), no parameters, in a command's transaction. */
static unsigned f23_make_selectable(const uint8_t *aid, size_t aid_len, bool *kept)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t d[64];
    size_t at = 0u;

    d[at++] = 0x00u;
    d[at++] = 0x00u;
    at = put_lv(d, at, aid, aid_len);
    d[at++] = 0x01u;
    d[at++] = 0x04u;
    d[at++] = 0x00u;
    d[at++] = 0x00u;
    return command_quiet(urdos_sd_install, &mno, 0xE6u, 0x08u, 0x00u, d, at, kept);
}

static void f23_expect(const char *what, unsigned sw, unsigned want, bool kept, bool want_kept)
{
    if (sw != want || kept != want_kept || !mno_holds_card_reset()) {
        printf("  sd install, f23, %s: '%04X' (expected '%04X'), transaction %s, the MNO-SD %s Card Reset\n", what, sw, want,
               kept ? "kept" : "not kept", mno_holds_card_reset() ? "holds" : "lost");
    }
    CHECK_EQ_U(sw, want);
    CHECK(kept == want_kept);
    CHECK(mno_holds_card_reset());
}

static void test_f23_card_reset_kept(void)
{
    static const uint8_t P80[] = { 0x80u };
    static const uint8_t P_CR[] = { 0x84u, 0x80u, 0x00u };
    static const uint8_t ONE = 0u;
    urdos_sd_call mno_call = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t elf[URDOS_APPLET_AID_MAX];
    uint8_t module[URDOS_APPLET_AID_MAX];
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t params[96];
    size_t params_len;
    urdos_sd_install_params ip;
    urdos_applet_record e;
    urdos_object_info info;
    urdos_object o;
    urdos_sd sd;
    unsigned free_entries = 0u;
    unsigned f;
    uint8_t x;
    unsigned sw;
    bool kept;

    /* 1. install_domain: two object entries free, three wanted: '6A84' before the give-up, the transaction held. */
    card_with(TEST_ON_SLICE_PAGE);
    mno_given_card_reset();
    test_work_begins();
    while (free_entries < 64u && urdos_sd_objects_room(card.fs, (uint8_t)(free_entries + 1u), 0u)) {
        free_entries++;
    }
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_SD_KEY;
    info.owner = urdos_fs_mf(card.fs);
    info.size = 1u;
    for (f = 0u; free_entries > 2u && f < free_entries - 2u; f++) {
        info.variant = (uint8_t)(0xE0u + f);
        CHECK_EQ_U(urdos_fs_object_create(card.fs, &info, &ONE), URDOS_FS_OK);
    }
    test_work_ends();
    CHECK(free_entries >= 3u);
    CHECK(urdos_sd_objects_room(card.fs, 2u, 0u) && !urdos_sd_objects_room(card.fs, 3u, 0u));
    sw = f23_install_domain(NEW_X, sizeof(NEW_X), P_CR, sizeof(P_CR), &kept);
    f23_expect("install_domain, no room", sw, 0x6A84u, kept, true);
    CHECK_EQ_U(index_of(NEW_X, sizeof(NEW_X)), 0xFFu);

    /* 2. install_domain: the storage's owner promises no octets, urdos_sd_create's FULL after the give-up: doomed. */
    card_with(TEST_ON_SLICE_PAGE);
    mno_given_card_reset();
    CHECK(card.profile != NULL && card.fs->storage == &card.profile->slice.storage);
    if (card.profile != NULL && card.fs->storage == &card.profile->slice.storage) {
        bool (*room)(void *ctx, uint32_t octets) = card.profile->slice.storage.room;

        card.profile->slice.storage.room = f23_no_room;
        sw = f23_install_domain(NEW_X, sizeof(NEW_X), P_CR, sizeof(P_CR), &kept);
        f23_expect("install_domain, FULL", sw, 0x6A84u, kept, false);
        /* Without Card Reset nothing was given up: the same FULL keeps the transaction (the abort made the slice again). */
        room = card.profile->slice.storage.room;
        card.profile->slice.storage.room = f23_no_room;
        sw = f23_install_domain(NEW_X, sizeof(NEW_X), P80, sizeof(P80), &kept);
        f23_expect("install_domain, FULL without Card Reset", sw, 0x6A84u, kept, true);
        card.profile->slice.storage.room = room;
    }
    CHECK_EQ_U(index_of(NEW_X, sizeof(NEW_X)), 0xFFu);

    /* 3. make_selectable of a domain whose install parameters do not read: '6581' before the give-up. */
    card_with(TEST_ON_SLICE_PAGE);
    CHECK(done_00(install_sd(&mno_call, 0x04u, NEW_X, sizeof(NEW_X), P80, 1u, (const uint8_t[]){ 0xC9u, 0x00u }, 2u)));
    x = index_of(NEW_X, sizeof(NEW_X));
    CHECK(x != 0xFFu);
    o = urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD_INSTALL, urdos_fs_mf(card.fs), x);
    CHECK(o != URDOS_OBJECT_NONE);
    test_work_begins();
    CHECK(urdos_fs_object_write(card.fs, o, 0u, &ONE, 1u));
    test_work_ends();
    CHECK(!urdos_sd_install_params_read(card.fs, x, false, &ip));
    mno_given_card_reset();
    sw = f23_make_selectable(NEW_X, sizeof(NEW_X), &kept);
    f23_expect("make_selectable, the parameters unread", sw, 0x6581u, kept, true);
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.life_cycle == 0x03u && (sd.privileges[0] & 0x04u) == 0u);

    /* 4. make_selectable of a domain that keeps four implicit selections: a fifth ('CF' of Card Reset) is '6A84' before it. */
    card_with(TEST_ON_SLICE_PAGE);
    CHECK(done_00(install_sd(&mno_call, 0x04u, NEW_X, sizeof(NEW_X), P80, 1u, (const uint8_t[]){ 0xC9u, 0x00u }, 2u)));
    x = index_of(NEW_X, sizeof(NEW_X));
    CHECK(x != 0xFFu && urdos_sd_install_params_read(card.fs, x, false, &ip));
    ip.kept = true;
    ip.implicit_count = URDOS_SD_INSTALL_IMPLICIT_MAX;
    for (f = 0u; f < URDOS_SD_INSTALL_IMPLICIT_MAX; f++) {
        ip.implicit[f] = (uint8_t)(0x41u + f);
    }
    test_work_begins();
    CHECK_EQ_U(urdos_sd_install_params_write(card.fs, x, &ip), URDOS_FS_OK);
    test_work_ends();
    mno_given_card_reset();
    sw = f23_make_selectable(NEW_X, sizeof(NEW_X), &kept);
    f23_expect("make_selectable, a domain's implicit selections", sw, 0x6A84u, kept, true);
    CHECK(sd_of(NEW_X, sizeof(NEW_X), &sd) && sd.life_cycle == 0x03u && (sd.privileges[0] & 0x04u) == 0u);

    /* 5. make_selectable of an applet that keeps four implicit selections: '6A84' before the give-up. */
    card_with(TEST_ON_SLICE_PAGE);
    CHECK(module_loaded(elf, &elf_len, module, &module_len));
    params_len = applet_params(params, 0u);
    CHECK(done_00(install_aid1(0x04u, (const uint8_t[]){ 0x00u }, 1u, params, params_len)));
    CHECK(aid1_entry(&e) && e.life_cycle == 0x03u);
    e.implicit_count = URDOS_APPLET_IMPLICIT_MAX;
    for (f = 0u; f < URDOS_APPLET_IMPLICIT_MAX; f++) {
        e.implicit[f] = (uint8_t)(0x41u + f);
    }
    test_work_begins();
    CHECK(urdos_applet_rt_applet_write(&card, &e));
    test_work_ends();
    mno_given_card_reset();
    sw = f23_make_selectable(module, module_len, &kept);
    f23_expect("make_selectable, an applet's implicit selections", sw, 0x6A84u, kept, true);
    CHECK(aid1_entry(&e) && e.life_cycle == 0x03u && (e.privileges[0] & 0x04u) == 0u);
    printf("sd install, Card Reset: the MNO-SD holds it after INSTALL of a domain refused for room (before the give-up) "
           "and for FULL (doomed), and after [for make selectable] refused for its parameters and a domain's or an applet's implicit "
           "selections (before the give-up)\n");
}

void test_sd_install(void);
void test_sd_install(void)
{
    test_role_table();
    test_parsers();
    test_install_domain();
    test_install_roles();
    test_install_applet();
    case_6_5_3_1_1();
    case_6_5_3_2_9();
    case_6_5_3_2_11();
    case_6_5_3_2_12();
    case_6_5_3_2_14();
    case_6_5_3_2_24();
    test_delete_key();
    test_delete_content();
    test_delete_hierarchy();
    test_power(TEST_ON_SLICE_PAGE, 0u);
    test_power(TEST_ON_SLICE_SECTOR, 0u);
    test_power(TEST_ON_SLICE_PAGE, 1u);
    test_power(TEST_ON_SLICE_SECTOR, 1u);
    test_power(TEST_ON_SLICE_PAGE, 2u);
    test_power(TEST_ON_SLICE_SECTOR, 2u);
    {
        unsigned b;

        for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
            test_power_refused(test_stored_backing(b));
        }
    }
    test_applet_life();
    test_applet_status();
    test_applet_roles();
    test_applet_with_load_file();
    case_6_5_1_1();
    case_6_5_3_1_2();
    case_6_5_3_2_3();
    case_6_5_3_2_4();
    case_6_5_3_2_5();
    test_in_sessions();
    test_session_context_reset();
    test_get_status_parts();
    test_get_status_deprecated();
    test_card_reset_kept();
    test_f23_card_reset_kept();
    test_power_applet(TEST_ON_SLICE_PAGE, 0u);
    test_power_applet(TEST_ON_SLICE_SECTOR, 0u);
    test_power_applet(TEST_ON_SLICE_PAGE, 1u);
    test_power_applet(TEST_ON_SLICE_SECTOR, 1u);
}
