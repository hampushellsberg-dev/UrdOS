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
 * UrdOS: the SEMS commands of the ELF Upgrade (GP Amendment I v1.2, "Amd I", clauses 7.4.2, 7.7.1,
 * 7.19, 7.20 and Annex A.1, pages 78, 82 and 107-112; rows A478 and A479) over GP Amendment H v1.1's
 * ELF Upgrade Process (core/src/elf_upgrade.c, MANAGE ELF UPGRADE at the Target on the virtual I/O):
 * - SEMS_BEGIN_MANAGE_ELF_UPGRADE ('5E') and SEMS_END_MANAGE_ELF_UPGRADE ('5F'), the block that decides what becomes of the
 *   SEMS_APDUs of MANAGE ELF UPGRADE inside it (Table 7-43);
 * - the update of an ELF a script loaded, by SEMS_INSTALL_FOR_LOAD at a higher version (clause 7.7.1: "a
 *   SEMS_INSTALL_FOR_LOAD command generates ... MANAGE ELF UPGRADE with the ELF AID ... if the ELF is already present").
 * The ELF Upgrade Process is switched (urdos_elf_upgrade_on); without it the two commands are '6F12' and an update '6985'.
 */
#include <string.h>

#include "internal.h"
#include "sems_card.h"
#include "urdos/elf_upgrade.h"
#include "urdos/applet_rt.h"
#include "urdos/sems.h"

#define AID_MIN 5u
#define AID_MAX 16u
#define CLA_GP 0x80u
#define ACTION_IGNORE 0x01u
#define ACTION_EXECUTE 0x02u
#define ACTION_INTERRUPT 0x03u
#define ACTION_RFU 0xFCu
/* Amd H Table 4-3: 'A1' the ELF Upgrade Request, '4F' the old ELF version's AID, '80' the options (Table 4-4). */
#define TAG_REQUEST 0xA1u
#define TAG_AID 0x4Fu
#define TAG_OPTIONS 0x80u
#define P1_RESUME 0x02u
#define P1_ABORT 0x04u

/* An LV of an AID (5..16) at `at`. */
static bool aid_lv(const uint8_t *v, size_t len, size_t *at, const uint8_t **aid, uint8_t *aid_len)
{
    if (*at >= len || v[*at] < AID_MIN || v[*at] > AID_MAX || (size_t)v[*at] > len - *at - 1u) {
        return false;
    }
    *aid_len = v[*at];
    *aid = &v[*at + 1u];
    *at += 1u + v[*at];
    return true;
}

/*
 * GP Amendment H v1.1 Table 4-8 (page 28): an INTERRUPTED status has b4 to b1 zero and b8 to b5 not. Here and not
 * urdos_elf_interrupted, which a build without the ELF Upgrade Process does not have (URDOS_HAS_ELF_UPGRADE).
 */
static bool interrupted(uint8_t status)
{
    return (status & 0x0Fu) == 0u && (status & 0xF0u) != 0u;
}

/*
 * Clause 7.19.1 on one ELF of the List: loaded with SEMS by the holder of this script, or preloaded with a '4D' that allows
 * its update (Table 4-8 b3). Table 7-45's first sub-bullet ("not loaded with SEMS") is read with the third ("preloaded but
 * the corresponding permission ... is missing"): a preloaded ELF with the permission passes (register page UX-44).
 * One a script of another holder loaded passes with the permission too, as clause 7.7.2 lets it ("or if update is allowed
 * by the tag '4D'").
 */
static bool update_allowed(urdos_card *card, const uint8_t *aid, uint8_t aid_len)
{
    urdos_sems_rights r;
    urdos_sems_owner o;

    if (urdos_sems_owner_find(urdos_sems_fs(card), aid, aid_len, &o) && o.what == (uint8_t)URDOS_SEMS_OWNED_ELF &&
        urdos_same_octets(o.holder, card->sems.holder, URDOS_SEMS_HOLDER_LEN)) {
        return true;
    }
    urdos_sems_rights_of(card, &r);
    return (urdos_sems_policy(&r, aid, aid_len) & URDOS_SEMS_POLICY_ELF_UPDATE) != 0u;
}

urdos_sw urdos_sems_cmd_begin_elf_upgrade(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                                          urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_load_file_record e;
    const uint8_t *elf = NULL;
    const uint8_t *listed = NULL;
    uint8_t elf_len = 0u;
    uint8_t listed_len = 0u;
    uint8_t major;
    uint8_t minor;
    uint8_t action;
    uint8_t count;
    uint8_t i;
    size_t at = 1u;
    size_t list_at;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Table 7-44: RFU, the ELF AID (5..16), the version's length (2) and version, Action, the List's count and its AIDs. */
    if (len < 1u || !aid_lv(v, len, &at, &elf, &elf_len) || len - at < 5u || v[at] != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    major = v[at + 1u];
    minor = v[at + 2u];
    action = v[at + 3u];
    count = v[at + 4u];
    at += 5u;
    list_at = at;
    for (i = 0u; i < count; i++) {
        if (!aid_lv(v, len, &at, &listed, &listed_len)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-43: b2 b1 '01', '10' or '11', the rest RFU; another is "Wrong SEMS command data" (Table 7-1 '6A88'). */
    if ((action & ACTION_RFU) != 0u || action == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 7.19.2: "shall not be nested", with itself and with SEMS_BEGIN_PERSO (Table 7-45 '6985'). */
    if (s->elf_block != (uint8_t)URDOS_SEMS_ELF_NONE || s->perso) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 7-45 '6A88': "ELF AID is not present on the SE" (the ELF of the version and every ELF of the List). */
    if (!urdos_sems_load_file_find(card, elf, elf_len, &e)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    at = list_at;
    for (i = 0u; i < count; i++) {
        urdos_load_file_record other;

        (void)aid_lv(v, len, &at, &listed, &listed_len);
        if (!urdos_sems_load_file_find(card, listed, listed_len, &other)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (!update_allowed(card, listed, listed_len)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* Clause 7.19.1: "strictly greater ... shall be executed"; equal or lower: as the Action says, INTERRUPT '6985'. */
    if (major > e.major || (major == e.major && minor > e.minor) || (action & ACTION_INTERRUPT) == ACTION_EXECUTE) {
        s->elf_block = (uint8_t)URDOS_SEMS_ELF_EXECUTE;
    } else if ((action & ACTION_INTERRUPT) == ACTION_IGNORE) {
        s->elf_block = (uint8_t)URDOS_SEMS_ELF_IGNORE;
    } else {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_sems_cmd_end_elf_upgrade(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                                        urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;

    (void)v;
    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Clause 7.20.2: "no parameter". */
    if (len != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-46: "SEMS_BEGIN_MANAGE_ELF_UPGRADE is missing". */
    if (s->elf_block == (uint8_t)URDOS_SEMS_ELF_NONE) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->elf_block = (uint8_t)URDOS_SEMS_ELF_NONE;
    return URDOS_SW_OK;
}

urdos_sw urdos_sems_elf_apdu(urdos_card *card, uint8_t cla, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *out, size_t room,
                             size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    bool more = s->elf_start_more;
#if URDOS_HAS_ELF_UPGRADE
    urdos_elf_p1_row role = urdos_elf_p1_role(p1);
    bool start = role == URDOS_ELF_P1_START_LAST || role == URDOS_ELF_P1_START_MORE;
#else
    /* A build without the ELF Upgrade Process has no Table 4-2 to read P1 by; the Target answers what it is sent. */
    bool start = (p1 & URDOS_ELF_P1_START) != 0u;
#endif
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    s->elf_start_more = false;
    /* Table 7-43 IGNORE: "The SEMS_APDU (MANAGE ELF UPGRADE) are silently ignored". */
    if (s->elf_block == (uint8_t)URDOS_SEMS_ELF_IGNORE) {
        return URDOS_SW_OK;
    }
    /*
     * Clause 7.4.2: a [start] follows SEMS_BEGIN_MANAGE_ELF_UPGRADE, "otherwise the error SW '6985'"; the requests of one
     * session come in several [start]s (Amd H Table 4-2 P1 b5), each but the first after the one before it.
     */
    if (start && (s->elf_block != (uint8_t)URDOS_SEMS_ELF_EXECUTE ||
                  (s->last != (uint8_t)URDOS_SEMS_CMD_BEGIN_MANAGE_ELF_UPGRADE && !(s->last == (uint8_t)URDOS_SEMS_CMD_APDU && more)))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = urdos_sems_vio_forward(card, cla, URDOS_ELF_INS, p1, p2, data, len, NULL, 0u, out, room, out_len, target_sw);
    if (sw == URDOS_SW_OK && start && (p1 & URDOS_ELF_P1_MORE_REQUESTS) != 0u && *target_sw == URDOS_SW_OK) {
        s->elf_start_more = true;
    }
    return sw;
}

bool urdos_sems_elf_waiting(urdos_card *card, const uint8_t *elf, uint8_t elf_len)
{
    bool names = false;
    uint8_t status = urdos_elf_session_of(card, elf, elf_len, &names);

    return names && (status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE || status == (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
}

bool urdos_sems_elf_in_session(urdos_card *card, const uint8_t *elf, uint8_t elf_len)
{
    bool names = false;
    uint8_t status = urdos_elf_session_of(card, elf, elf_len, &names);

    return names && status != (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION && status != (uint8_t)URDOS_ELF_UPGRADE_COMPLETED;
}

urdos_sw urdos_sems_elf_update(urdos_card *card, const uint8_t *elf, uint8_t elf_len, uint8_t *out, size_t room, size_t *out_len,
                               urdos_sw *target_sw)
{
    uint8_t data[2u + 2u + AID_MAX + 3u];
    bool names = false;
    uint8_t status;

    *out_len = 0u;
    *target_sw = 0u;
    /* Clause 7.7.1: "If the SE supports [Amd H]": without the ELF Upgrade Process an update is refused (register page UX-44). */
    if (!urdos_elf_upgrade_on()) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    status = urdos_elf_session_of(card, elf, elf_len, &names);
    if (status != (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION && status != (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
        /*
         * A session there already: one of another ELF is '6985' (one session at a time, Amd H page 23). One of this ELF
         * is the same script replayed after a cut (Annex A.1: "the SEMS Device Agent should replay the same script"): an
         * interrupted Saving Phase is resumed ([resume], page 14, when option b8 has not resumed it before this command); a
         * session that waits for the new version has it loaded.
         */
        if (!names) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (interrupted(status)) {
            return urdos_sems_vio_forward(card, CLA_GP, URDOS_ELF_INS, P1_RESUME, 0x00u, NULL, 0u, NULL, 0u, out, room, out_len, target_sw);
        }
        return URDOS_SW_OK;
    }
    /*
     * Annex A.1 steps 1 to 3 by MANAGE ELF UPGRADE [start] (Amd H Table 4-3): one request for the ELF, the new version of the
     * same AID (page 25), "including all options set" (clause 7.7.1, Table 4-4: b3 the Restore Phase at the last LOAD, steps
     * 5 and 6; b8 a session a cut interrupted resumed at power-up).
     */
    data[0] = TAG_REQUEST;
    data[1] = (uint8_t)(2u + elf_len + 3u);
    data[2] = TAG_AID;
    data[3] = elf_len;
    memcpy(&data[4], elf, elf_len);
    data[4u + elf_len] = TAG_OPTIONS;
    data[5u + elf_len] = 1u;
    data[6u + elf_len] = (uint8_t)URDOS_ELF_OPTIONS_KNOWN;
    return urdos_sems_vio_forward(card, CLA_GP, URDOS_ELF_INS, URDOS_ELF_P1_START, 0x00u, data, 7u + elf_len, NULL, 0u, out, room, out_len,
                                  target_sw);
}

urdos_sw urdos_sems_elf_replay(urdos_card *card, const uint8_t *elf, uint8_t elf_len, uint8_t *out, size_t room, size_t *out_len,
                               urdos_sw *target_sw)
{
    bool names = false;
    uint8_t status;

    *out_len = 0u;
    *target_sw = 0u;
    if (!urdos_elf_upgrade_on()) {
        return URDOS_SW_OK;
    }
    status = urdos_elf_session_of(card, elf, elf_len, &names);
    /*
     * A session a cut interrupted in the Restore Phase (Amd H Table 4-8 '40' to '60'): option b8 resumes it before the next
     * command (page 26); one still interrupted when the script comes back is resumed here by [resume] (page 15).
     */
    if (names && interrupted(status)) {
        return urdos_sems_vio_forward(card, CLA_GP, URDOS_ELF_INS, P1_RESUME, 0x00u, NULL, 0u, NULL, 0u, out, room, out_len, target_sw);
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_sems_elf_abort(urdos_card *card, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    return urdos_sems_vio_forward(card, CLA_GP, URDOS_ELF_INS, P1_ABORT, 0x00u, NULL, 0u, NULL, 0u, out, room, out_len, target_sw);
}
