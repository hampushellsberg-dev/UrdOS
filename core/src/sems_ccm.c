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
 * UrdOS: the SEMS commands of Card Content Management over the virtual I/O (GP Amendment I v1.2, "Amd I", clauses 4.4,
 * 4.9, 4.10, 4.11 and 7.5 to 7.10, pages 28, 56-58 and 80-90; rows A448, A454, A455, A456, A469, A470, A471, A472):
 * SEMS_BEGIN_PERSO and SEMS_END_PERSO, SEMS_INSTALL_FOR_LOAD and SEMS_LOAD, SEMS_INSTALL_FOR_INSTALL, SEMS_DELETE.
 * Each checks what the certificate chain of the running script allows (the rights of core/src/sems_cert.c over the
 * owner records of core/src/sems.c), then generates its GlobalPlatform command for the Target (core/src/ sems_vio.c
 * urdos_sems_vio_forward: "The current Security Level is applied"), and records the owner of what it created once the
 * Target took it (clause 4.7.1.1: "The certificate holder identifier ... is saved by the OPEN").
 */
#include <string.h>

#include "internal.h"
#include "sd_load.h"
#include "sems_card.h"
#include "urdos/privilege.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#define AID_MIN 5u
#define AID_MAX 16u
#define CLA_GP 0x80u
#define INS_DELETE 0xE4u
#define INS_INSTALL 0xE6u
#define INS_LOAD 0xE8u
#define P1_FOR_LOAD 0x02u
#define P1_LAST_BLOCK 0x80u
#define TAG_AID 0x4Fu
/* Table 7-15: the two Install Options. */
#define OPTION_INSTALL 0x04u
#define OPTION_INSTALL_SELECTABLE 0x0Cu
/* Table 7-17: P2 '00' (the object) or '80' (the object and related ones). */
#define P2_RELATED 0x80u

static bool aid_ok(uint8_t len)
{
    return len >= AID_MIN && len <= AID_MAX;
}

/* An LV with a length of one octet at `at`. */
static bool lv(const uint8_t *v, size_t len, size_t *at, const uint8_t **value, uint8_t *value_len)
{
    if (*at >= len || (size_t)v[*at] > len - *at - 1u) {
        return false;
    }
    *value_len = v[*at];
    *value = &v[*at + 1u];
    *at += 1u + v[*at];
    return true;
}

/* A length of one to three octets (BER: n, '81' n, '82' n n) and the field after it, as GPCS v2.4 Table 11-43 has them. */
static bool lv_long(const uint8_t *v, size_t len, size_t *at, size_t *value_len)
{
    size_t n;

    if (*at >= len) {
        return false;
    }
    if (v[*at] < 0x80u) {
        n = v[*at];
        *at += 1u;
    } else if (v[*at] == 0x81u && *at + 1u < len && v[*at + 1u] >= 0x80u) {
        n = v[*at + 1u];
        *at += 2u;
    } else if (v[*at] == 0x82u && *at + 2u < len && v[*at + 1u] != 0u) {
        n = ((size_t)v[*at + 1u] << 8) | v[*at + 2u];
        *at += 3u;
    } else {
        return false;
    }
    if (n > len - *at) {
        return false;
    }
    *value_len = n;
    *at += n;
    return true;
}

static bool target_ok(urdos_sw target_sw)
{
    return target_sw == URDOS_SW_OK;
}

/* An owner record of the running script: the holder of the last certificate and the SP Device Application's digest. */
static void owner_of(urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint8_t what, urdos_sems_owner *o)
{
    memset(o, 0, sizeof(*o));
    o->aid_len = aid_len;
    memcpy(o->aid, aid, aid_len);
    o->what = what;
    memcpy(o->holder, card->sems.holder, URDOS_SEMS_HOLDER_LEN);
    if (card->sems.device_given) {
        memcpy(o->device, card->sems.device, URDOS_SEMS_HASH_LEN);
    }
}

static bool holder_is(const urdos_card *card, const urdos_sems_owner *o)
{
    return urdos_same_octets(o->holder, card->sems.holder, URDOS_SEMS_HOLDER_LEN);
}

/* ---- the PERSO block (clauses 4.10, 7.5, 7.6) ---- */

/* An "Application" of the SE by its AID: a domain or an applet instance. */
static bool application_present(urdos_card *card, const uint8_t *aid, uint8_t aid_len)
{
    urdos_applet_record a;
    bool platform = false;
    uint8_t index = 0u;

    return urdos_sems_domain_find(card, aid, aid_len, &platform, &index) || urdos_sems_applet_find(card, aid, aid_len, &a);
}

urdos_sw urdos_sems_cmd_begin_perso(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    uint8_t kept[16];
    uint8_t kept_len = 0u;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Table 7-7: Logical Channel ID (RFU), the AID's length, the AID (5..16). */
    if (len < 2u || !aid_ok(v[1]) || len != 2u + v[1]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * Clause 4.10.1: "the SEMS Application simply aborts processing (the SEMS script is malformed)"; Table
     * 7-8 '6985'. Clause 7.19.2: "SEMS_BEGIN_PERSO and SEMS_BEGIN_MANAGE_ELF_UPGRADE shall not be nested".
     */
    if (s->perso || s->elf_block != (uint8_t)URDOS_SEMS_ELF_NONE) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->perso = true;
    /* Clause 7.5.1: "already present on the SE, the sequence ... shall be parsed but not executed ... '9000' ... for all commands". */
    if (application_present(card, &v[2], v[1])) {
        s->perso_skip = true;
        return URDOS_SW_OK;
    }
    s->perso_skip = false;
    /* Clause 4.10.1: "If the Current Personalized Application AID is empty, the SEMS Application sets its value". */
    if (!urdos_sems_perso_aid(urdos_sems_fs(card), kept, &kept_len)) {
        s->perso = false;
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if (kept_len == 0u && !urdos_sems_perso_put(urdos_sems_fs(card), &v[2], v[1])) {
        s->perso = false;
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_sems_cmd_end_perso(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    bool skipped = s->perso_skip;

    (void)v;
    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Clause 7.6.1: "This command has no data field". */
    if (len != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-9: "Nested SEMS_END_PERSO command" (one without its SEMS_BEGIN_PERSO). */
    if (!s->perso) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->perso = false;
    s->perso_skip = false;
    /* Clause 4.10.2: "The SEMS Application clears the value of the Current Personalized Application AID". */
    if (!skipped && !urdos_sems_perso_put(urdos_sems_fs(card), NULL, 0u)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    return URDOS_SW_OK;
}

/*
 * The DELETE the OPEN makes of an Application whose PERSO block was interrupted: by the domain it is associated with, at
 * the script's own Security Level (the frame verified), as the forwarding makes it.
 */
static urdos_sw delete_by_owner_domain(urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *absent)
{
    urdos_sd_handler *handler = urdos_domain_handler((int)URDOS_RAM_DELETE);
    urdos_applet_record a;
    urdos_sd_call call;
    urdos_command cmd;
    urdos_response resp;
    urdos_sd sd;
    uint8_t data[2u + AID_MAX];
    uint8_t answer[8];
    bool platform = false;
    uint8_t index = 0u;
    uint8_t performer = 0u;

    *absent = false;
    if (urdos_sems_domain_find(card, aid, aid_len, &platform, &index)) {
        /* A domain associated with itself is its own performer, whose DELETE refuses itself ('6985', core/src/sd_delete.c delete_domain). */
        if (!urdos_sd_read(urdos_domain_fs(card, platform), index, &sd)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        performer = sd.associated;
    } else if (urdos_sems_applet_find(card, aid, aid_len, &a)) {
        if (!urdos_sems_domain_find(card, a.sd_aid, a.sd_aid_len, &platform, &performer)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    } else {
        *absent = true;
        return URDOS_SW_OK;
    }
    data[0] = TAG_AID;
    data[1] = aid_len;
    memcpy(&data[2], aid, aid_len);
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = (uint8_t)(CLA_GP | 0x04u);
    cmd.ins = INS_DELETE;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)(2u + aid_len);
    cmd.data = data;
    cmd.data_len = (uint16_t)(2u + aid_len);
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SEMS;
    call.domain = performer;
    call.platform = platform;
    call.key_domain = performer;
    call.level = (uint8_t)(URDOS_SEMS_LEVEL_AUTHENTICATED | URDOS_SEMS_LEVEL_C_MAC | URDOS_SEMS_LEVEL_C_DECRYPTION);
    call.ctx = card;
    call.response_room = (uint16_t)sizeof(answer);
    resp.buf = answer;
    resp.len = 0u;
    return handler(card, &call, &cmd, &resp);
}

bool urdos_sems_perso_recover(urdos_card *card)
{
    uint8_t aid[16];
    uint8_t aid_len = 0u;
    bool absent = false;
    urdos_sw sw;

    if (!urdos_sems_perso_aid(urdos_sems_fs(card), aid, &aid_len) || aid_len == 0u) {
        return true;
    }
    /*
     * Clause 7.5.1: "the Application with the same AID as the one given as a parameter in the SEMS_BEGIN_PERSO command
     * shall be deleted upon the next PROCESS SCRIPT COMMAND APDU command containing an Authentication Frame"; the AID
     * cleared with it. One that is not deleted (refused by its domain) stays named, and the next frame tries again.
     */
    sw = delete_by_owner_domain(card, aid, aid_len, &absent);
    if (sw != URDOS_SW_OK) {
        return true;
    }
    if (!absent) {
        (void)urdos_sems_owner_drop(urdos_sems_fs(card), aid, aid_len);
    }
    return urdos_sems_perso_put(urdos_sems_fs(card), NULL, 0u);
}

/* ---- SEMS_INSTALL_FOR_LOAD and SEMS_LOAD (clauses 4.9, 7.7, 7.8, Annex A.1) ---- */

urdos_sw urdos_sems_cmd_install_for_load(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                                         urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_load_file_record e;
    urdos_sems_rights r;
    urdos_sems_owner o;
    const uint8_t *elf;
    const uint8_t *sd;
    const uint8_t *hash;
    uint8_t elf_len = 0u;
    uint8_t sd_len = 0u;
    uint8_t hash_len = 0u;
    size_t n = 0u;
    size_t at = 5u;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
    /*
     * Table 7-10: Logical Channel ID (RFU), License byte, the ELF version's length (2) and version, then INSTALL [for
     * load]'s own data field (GPCS v2.4 Table 11-42): the ELF AID (5..16), the SD AID (0 or 5..16), the Load File Data
     * Block Hash, the Load Parameters (a length of 1 or 2 octets), the Load Token (a length of 1 to 3).
     */
    if (len < 5u || v[2] != 2u || !lv(v, len, &at, &elf, &elf_len) || !aid_ok(elf_len) || !lv(v, len, &at, &sd, &sd_len) ||
        (sd_len != 0u && !aid_ok(sd_len)) || !lv(v, len, &at, &hash, &hash_len) || !lv_long(v, len, &at, &n) || !lv_long(v, len, &at, &n) ||
        at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "0 means ... 1 means ...": no other License byte ('6A88', Table 7-1 "Wrong SEMS command data"). */
    if (v[1] > 1u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    urdos_sems_rights_of(card, &r);
    if (urdos_sems_load_file_find(card, elf, elf_len, &e)) {
        /* Table 7-11: "The ELF is present on the SE but has not been loaded via the SEMS mechanism". */
        if (!urdos_sems_owner_find(urdos_sems_fs(card), elf, elf_len, &o) || o.what != (uint8_t)URDOS_SEMS_OWNED_ELF) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /* Clause 7.7.2: "higher than or equal to the version specified ... shall be silently ignored", with the SEMS_LOADs after it. */
        if (e.major > v[3] || (e.major == v[3] && e.minor >= v[4])) {
            /*
             * Annex A.1, "the SEMS Device Agent should replay the same script": a cut in the last SEMS_LOAD's Restore
             * Phase leaves the new version loaded and its owner record at the old one; the replay at that version resumes
             * a session the cut interrupted and brings the record to the version on the card (register page UX-44).
             */
            if (e.major == v[3] && e.minor == v[4] && (o.version[0] != v[3] || o.version[1] != v[4]) &&
                (holder_is(card, &o) || (urdos_sems_policy(&r, elf, elf_len) & URDOS_SEMS_POLICY_ELF_UPDATE) != 0u)) {
                sw = urdos_sems_elf_replay(card, elf, elf_len, out, room, out_len, target_sw);
                if (sw != URDOS_SW_OK || (*target_sw != 0u && !target_ok(*target_sw))) {
                    return sw;
                }
                o.version[0] = v[3];
                o.version[1] = v[4];
                if (urdos_sems_owner_put(urdos_sems_fs(card), &o) != URDOS_SW_OK) {
                    return URDOS_SW_EXEC_MEMORY_UNCHANGED;
                }
            }
            s->load = (uint8_t)URDOS_SEMS_LOAD_IGNORED;
            return URDOS_SW_OK;
        }
        /*
         * A479: a higher version is an update, which "may only be" made "by the SEMS SP certificate holder that
         * initially loaded the ELF or if update is allowed by the tag '4D'" (clause 7.7.2): Annex A.1's steps 1 to 3
         * by GP Amendment H's ELF Upgrade at the Target (core/src/sems_elf.c), then INSTALL [for load] below (step 4).
         */
        if (!holder_is(card, &o) && (urdos_sems_policy(&r, elf, elf_len) & URDOS_SEMS_POLICY_ELF_UPDATE) == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        sw = urdos_sems_elf_update(card, elf, elf_len, out, room, out_len, target_sw);
        if (sw != URDOS_SW_OK || !target_ok(*target_sw)) {
            return sw;
        }
    } else if (urdos_sems_elf_waiting(card, elf, elf_len)) {
        /*
         * Annex A.1 step 4: an update whose load failed or was cut keeps the saved data "until ... A further attempt
         * to load the ELF succeeds"; the further attempt is the update's, under the same rule of clause 7.7.2.
         */
        if (!urdos_sems_owner_find(urdos_sems_fs(card), elf, elf_len, &o) || o.what != (uint8_t)URDOS_SEMS_OWNED_ELF ||
            (!holder_is(card, &o) && (urdos_sems_policy(&r, elf, elf_len) & URDOS_SEMS_POLICY_ELF_UPDATE) == 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    } else if (!urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_ELF, urdos_sems_owner_count(urdos_sems_fs(card), s->holder, (uint8_t)URDOS_SEMS_OWNED_ELF)) ||
               !urdos_sems_owner_room(urdos_sems_fs(card), elf, elf_len)) {
        /*
         * Clause 7.7.2: "rejected if it is not allowed by the CERT.SP.AUT certificate or if the holder ... has already loaded
         * more ELFs than allowed by CCM rights (tag '48') while not having the right to create an AMSD"; Table 7-11 "No right
         * to load an ELF". An owner record for the ELF must find its place before the Target loads it.
         */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = urdos_sems_vio_forward(card, CLA_GP, INS_INSTALL, P1_FOR_LOAD, 0x00u, &v[5], len - 5u, NULL, 0u, out, room, out_len, target_sw);
    if (sw == URDOS_SW_OK && target_ok(*target_sw)) {
        s->load = (uint8_t)URDOS_SEMS_LOAD_RUNNING;
        s->load_aid_len = elf_len;
        memcpy(s->load_aid, elf, elf_len);
        s->load_license = v[1];
        s->load_version[0] = v[3];
        s->load_version[1] = v[4];
    }
    return sw;
}

urdos_sw urdos_sems_cmd_load(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_sems_owner o;
    bool last;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    /* Clause 7.8.2: "The previous SEMS command shall be a successful SEMS_INSTALL_FOR_LOAD ... or SEMS_LOAD". */
    if ((s->last != (uint8_t)URDOS_SEMS_CMD_INSTALL_FOR_LOAD && s->last != (uint8_t)URDOS_SEMS_CMD_LOAD) || s->load == (uint8_t)URDOS_SEMS_LOAD_NONE) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 7-12: Logical Channel ID (RFU), P1, P2, Lc, C-DATA (1..n, Lc octets). */
    if (len < 5u || v[3] == 0u || len != 4u + v[3]) {
        s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
        return URDOS_SW_INCORRECT_DATA;
    }
    last = (v[1] & P1_LAST_BLOCK) != 0u;
    if (s->load == (uint8_t)URDOS_SEMS_LOAD_IGNORED) {
        if (last) {
            s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
        }
        return URDOS_SW_OK;
    }
    sw = urdos_sems_vio_forward(card, CLA_GP, INS_LOAD, v[1], v[2], &v[4], v[3], NULL, 0u, out, room, out_len, target_sw);
    if (sw != URDOS_SW_OK || !target_ok(*target_sw)) {
        s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
        return sw;
    }
    if (last) {
        /* Clause 4.9: "If loading is successful, the ELF shall be internally associated with the certificate holder identifier". */
        s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
        owner_of(card, s->load_aid, s->load_aid_len, (uint8_t)URDOS_SEMS_OWNED_ELF, &o);
        o.license = s->load_license;
        o.version[0] = s->load_version[0];
        o.version[1] = s->load_version[1];
        if (urdos_sems_owner_put(urdos_sems_fs(card), &o) != URDOS_SW_OK) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    return URDOS_SW_OK;
}

/* ---- SEMS_INSTALL_FOR_INSTALL (clauses 4.4, 7.9) ---- */

urdos_sw urdos_sems_cmd_install_for_install(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                                            urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_sems_rights r;
    urdos_sems_owner o;
    urdos_sems_owner elf_owner;
    const uint8_t *elf;
    const uint8_t *module;
    const uint8_t *app;
    const uint8_t *priv;
    uint8_t elf_len = 0u;
    uint8_t module_len = 0u;
    uint8_t app_len = 0u;
    uint8_t priv_len = 0u;
    uint8_t licensed = 0u;
    size_t params = 0u;
    size_t at = 2u;
    bool sd;
    bool am;
    uint8_t what;
    urdos_sems_right right;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    /*
     * Table 7-14: Logical Channel ID (RFU), Install Options, then INSTALL [for install]'s data field (GPCS v2.4 Table
     * 11-43): ELF AID, Executable Module AID, Application AID (5..16 each), the privileges (1 or 3), the install
     * parameters (a length of 1 or 2 octets), the install token's length "0 (No Token)".
     */
    if (len < 2u || !lv(v, len, &at, &elf, &elf_len) || !aid_ok(elf_len) || !lv(v, len, &at, &module, &module_len) || !aid_ok(module_len) ||
        !lv(v, len, &at, &app, &app_len) || !aid_ok(app_len) || !lv(v, len, &at, &priv, &priv_len) || (priv_len != 1u && priv_len != 3u) ||
        !lv_long(v, len, &at, &params) || at + 1u != len || v[at] != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-15: '04' [for install], '0C' [for install and make selectable]; another is "Wrong SEMS command data". */
    if (v[1] != OPTION_INSTALL && v[1] != OPTION_INSTALL_SELECTABLE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    urdos_sems_rights_of(card, &r);
    sd = (priv[0] & 0x80u) != 0u;
    am = sd && priv_len == 3u && (priv[1] & 0x40u) != 0u;
    what = (uint8_t)(am ? URDOS_SEMS_OWNED_AMSD : sd ? URDOS_SEMS_OWNED_SD : URDOS_SEMS_OWNED_APP);
    right = am ? URDOS_SEMS_RIGHT_AMSD : sd ? URDOS_SEMS_RIGHT_SD : URDOS_SEMS_RIGHT_APP;
    /* Clause 7.9.2: "shall fail if the privileges defined in the payload are not defined in tag 'C5' or 'C6'"; Table 7-16 "Privilege not authorized". */
    if (!urdos_sems_privileges_allowed(&r, sd, priv, priv_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The instantiation of an Application or SD shall be allowed by the CERT.SP.AUT"; the counters unless an AMSD may be created (clause 4.4). */
    if (!urdos_sems_right_allows(&r, right, urdos_sems_owner_count(urdos_sems_fs(card), s->holder, what))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * "If the instantiation of an Application from the ELF requires a License and the ELF was not loaded by a SEMS script
     * performed by the same SP certificate holder": the licence '4B' of the ELF, and its count of instances unless the
     * holder may create an AMSD. An ELF loaded otherwise (a preloaded one, row A448) asks for no licence.
     */
    if (urdos_sems_owner_find(urdos_sems_fs(card), elf, elf_len, &elf_owner) && elf_owner.what == (uint8_t)URDOS_SEMS_OWNED_ELF &&
        elf_owner.license != 0u && !holder_is(card, &elf_owner)) {
        if (!urdos_sems_license(&r, elf, elf_len, &licensed)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (urdos_sems_instances_of(card, elf, elf_len, s->holder) >= licensed && urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_AMSD) == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (!urdos_sems_owner_room(urdos_sems_fs(card), app, app_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = urdos_sems_vio_forward(card, CLA_GP, INS_INSTALL, v[1], 0x00u, &v[2], len - 2u, NULL, 0u, out, room, out_len, target_sw);
    if (sw != URDOS_SW_OK || !target_ok(*target_sw)) {
        return sw;
    }
    /* Clauses 4.7.1.1 and 7.9.2: the holder saved with the Application (an SD's "the OPEN saves"), the SP Device Application with it (clause 4.11). */
    owner_of(card, app, app_len, what, &o);
    if (urdos_sems_owner_put(urdos_sems_fs(card), &o) != URDOS_SW_OK) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* Clause 7.11.2: SEMS_PULL_KEY names the Application of "the most recently executed SEMS_INSTALL_FOR_INSTALL". */
    urdos_sems_installed(card, app, app_len);
    return URDOS_SW_OK;
}

/* ---- SEMS_DELETE (clauses 4.11, 7.10) ---- */

/* Clause 7.10.2: "a Security Domain shall only be deleted: If the SD has no associated entities: neither SDs nor Applications nor ELFs". */
static bool domain_has_entities(urdos_card *card, bool platform, uint8_t index, const uint8_t *aid, uint8_t aid_len)
{
    urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_applet_record a;
    urdos_load_file_record e;
    urdos_sd sd;
    uint8_t i;
    uint8_t k;
    uint16_t owner = 0u;

    for (i = 0u; fs != NULL && i < URDOS_SD_MAX; i++) {
        if (i != index && urdos_sd_read(fs, i, &sd) && sd.associated == index) {
            return true;
        }
    }
    for (k = 0u; card->applet_rt != NULL && k < 2u; k++) {
        const urdos_area *area;

        if (!urdos_sd_load_owner(card, k == 0u, &owner)) {
            continue;
        }
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            if (urdos_applet_rt_applet_at(card, owner, i, &a) && a.sd_aid_len == aid_len && memcmp(a.sd_aid, aid, aid_len) == 0) {
                return true;
            }
        }
        area = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
        for (i = 0u; area != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
            if (urdos_applet_rt_load_file_at(area, i, &e) && e.sd_aid_len == aid_len && memcmp(e.sd_aid, aid, aid_len) == 0) {
                return true;
            }
        }
    }
    return false;
}

urdos_sw urdos_sems_cmd_delete(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_load_file_record e;
    urdos_applet_record a;
    urdos_sems_rights r;
    urdos_sems_owner o;
    const uint8_t *aid;
    uint8_t aid_len;
    bool platform = false;
    uint8_t index = 0u;
    bool domain;
    bool owned;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    /* Table 7-17: Logical Channel ID (RFU), P1 '00', P2 '00' or '80', Lc, DELETE's data field ('4F' and the AID first, GPCS v2.4 Table 11-22). */
    if (len < 4u || v[3] < 2u || len != 4u + v[3] || v[4] != TAG_AID || !aid_ok(v[5]) || (size_t)v[5] + 2u > v[3]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (v[1] != 0x00u || (v[2] != 0x00u && v[2] != P2_RELATED)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    aid = &v[6];
    aid_len = v[5];
    domain = urdos_sems_domain_find(card, aid, aid_len, &platform, &index);
    /* Clause 7.10.1: "If the Application or ELF to be deleted is not present on the SE, SEMS_DELETE returns SW '9000'" (row A480 (3)). */
    if (!domain && !urdos_sems_applet_find(card, aid, aid_len, &a) && !urdos_sems_load_file_find(card, aid, aid_len, &e)) {
        /*
         * Annex A.1 step 4: an ELF an update deleted and waits for keeps its instances' data "until ... A SEMS_DELETE
         * successfully deletes the ELF": the session given up by MANAGE ELF UPGRADE [abort] (Amd H clause 3.2.3, the
         * saved data deleted), under clause 7.10.2's holder rule, and the ELF's owner record with it.
         */
        if (urdos_sems_elf_waiting(card, aid, aid_len)) {
            if (!urdos_sems_owner_find(urdos_sems_fs(card), aid, aid_len, &o) || o.what != (uint8_t)URDOS_SEMS_OWNED_ELF || !holder_is(card, &o)) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            sw = urdos_sems_elf_abort(card, out, room, out_len, target_sw);
            if (sw == URDOS_SW_OK && target_ok(*target_sw)) {
                (void)urdos_sems_owner_drop(urdos_sems_fs(card), aid, aid_len);
            }
            return sw;
        }
        /*
         * An owner record the flash refused to drop after the [abort] is the record of an ELF that is on the card
         * no more and in no session; the SEMS_DELETE replayed (Annex A.1) removes it, under the same holder rule.
         */
        if (!urdos_sems_elf_in_session(card, aid, aid_len) && urdos_sems_owner_find(urdos_sems_fs(card), aid, aid_len, &o) &&
            o.what == (uint8_t)URDOS_SEMS_OWNED_ELF && holder_is(card, &o) && !urdos_sems_owner_drop(urdos_sems_fs(card), aid, aid_len)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        return URDOS_SW_OK;
    }
    owned = urdos_sems_owner_find(urdos_sems_fs(card), aid, aid_len, &o);
    urdos_sems_rights_of(card, &r);
    if (!domain && urdos_sems_load_file_find(card, aid, aid_len, &e)) {
        /*
         * An ELF: "An ELF loaded through GlobalPlatform commands (i.e. without SEMS command) may not be deleted with a SEMS
         * script"; "If there is no Application instantiated from the ELF"; "signed by the same SEMS SP certificate holder as
         * the SEMS script used to load or update the ELF". Table 7-18 '6985'.
         */
        if (!owned || o.what != (uint8_t)URDOS_SEMS_OWNED_ELF || urdos_sems_instances_of(card, aid, aid_len, NULL) != 0u || !holder_is(card, &o)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    } else {
        /*
         * An Application or an SSD: "provided by the SP Device Application which provided the SEMS script used to create
         * the instance" (the digest of STORE DATA '4F', clause 6.4.4) and "signed by the same SEMS SP certificate holder ...
         * or the deletion is allowed by tag '4D'". One no script created has neither (clause 4.11).
         */
        if (!owned || o.what == (uint8_t)URDOS_SEMS_OWNED_ELF || !s->device_given || !urdos_same_octets(o.device, s->device, URDOS_SEMS_HASH_LEN)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!holder_is(card, &o) && (urdos_sems_policy(&r, aid, aid_len) & URDOS_SEMS_POLICY_DELETE) == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (domain && domain_has_entities(card, platform, index, aid, aid_len)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /*
     * The Target's level is its own trust of the script (clause 4.7.1.2); clause 7.4.2's comparison of holders is
     * SEMS_APDU's. Clause 7.10.2's conditions, checked above, are what allows the deletion ("or the deletion is
     * allowed by tag '4D'"), so an Application another holder created goes at the Target's level too.
     */
    sw = urdos_sems_vio_forward(card, CLA_GP, INS_DELETE, v[1], v[2], &v[4], v[3], NULL, 0u, out, room, out_len, target_sw);
    if (sw == URDOS_SW_OK && target_ok(*target_sw)) {
        (void)urdos_sems_owner_drop(urdos_sems_fs(card), aid, aid_len);
    }
    return sw;
}
