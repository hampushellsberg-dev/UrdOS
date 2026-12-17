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
 * UrdOS: the OPEN's virtual I/O for the SEMS Application (GP Amendment I v1.2, "Amd I", clauses 4.7.1,
 * 4.7.1.1, 4.7.1.2, 7.3 and 7.4, pages 47-49 and 77-79; rows A445, A468): the Target a SEMS_SELECT chooses,
 * the checks of clause 4.7.1.2 on every CAPDU forwarded to it, the CAPDU given to the Target's handler as a
 * command of a security domain (urdos_sd_call, core/src/internal.h, transport URDOS_SD_BY_SEMS) with the
 * Security Level of the script's trust, and SEMS_SELECT and SEMS_APDU themselves.
 *
 * The Target is a Security Domain (register page UD-10): the virtual I/O "enables the SEMS Application to forward
 * GlobalPlatform CCM commands to specific Security Domains" (page 47), and a domain of this card is native, so its
 * commands are its handlers (core/src/domain.c urdos_domain_handler), reached here as the RAM of TS 102 226 reaches them
 * (core/src/rfm.c). An applet is not selected on the virtual I/O ('6999', Table 7-4); it is personalized through its
 * domain (INSTALL [for personalization] and STORE DATA by SEMS_APDU, clause 4.10's first scheme).
 */
#include <string.h>

#include "casd.h"
#include "internal.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "sems_card.h"
#include "urdos/domain.h"
#include "urdos/elf_upgrade.h"
#include "urdos/applet_rt.h"
#include "urdos/privilege.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#define AID_MIN 5u
#define AID_MAX 16u
#define INS_INSTALL 0xE6u
#define INS_GET_STATUS 0xF2u
#define INS_SET_STATUS 0xF0u
#define TAG_AID 0x4Fu
/* Clause 4.7.1.2: "always including the Secure Messaging bit in the CLA byte" (ISO/IEC 7816-4 b3 of a first interindustry or proprietary class). */
#define CLA_SECURE_MESSAGING 0x04u

/* ---- clause 7.4.2 as rows ---- */

static const uint8_t APDU_INS[URDOS_SEMS_APDU_COUNT] = {
#define X(name, ins, mask, value, rule) (ins),
    URDOS_SEMS_APDU_ROWS(X)
#undef X
};
static const uint8_t APDU_MASK[URDOS_SEMS_APDU_COUNT] = {
#define X(name, ins, mask, value, rule) (mask),
    URDOS_SEMS_APDU_ROWS(X)
#undef X
};
static const uint8_t APDU_VALUE[URDOS_SEMS_APDU_COUNT] = {
#define X(name, ins, mask, value, rule) (value),
    URDOS_SEMS_APDU_ROWS(X)
#undef X
};
static const urdos_sems_apdu_rule APDU_RULE[URDOS_SEMS_APDU_COUNT] = {
#define X(name, ins, mask, value, rule) (rule),
    URDOS_SEMS_APDU_ROWS(X)
#undef X
};

urdos_sems_apdu_row urdos_sems_apdu_row_of(uint8_t ins, uint8_t p1)
{
    unsigned i;

    for (i = 0u; i < (unsigned)URDOS_SEMS_APDU_COUNT; i++) {
        if (APDU_INS[i] == ins && (p1 & APDU_MASK[i]) == APDU_VALUE[i]) {
            return (urdos_sems_apdu_row)i;
        }
    }
    return URDOS_SEMS_APDU_COUNT;
}

urdos_sems_apdu_rule urdos_sems_apdu_rule_of(urdos_sems_apdu_row row)
{
    return row < URDOS_SEMS_APDU_COUNT ? APDU_RULE[row] : (urdos_sems_apdu_rule)0;
}

/* ---- the GlobalPlatform Registry of the SE, as the SEMS commands look at it ---- */

static bool same(const uint8_t *a, uint8_t a_len, const uint8_t *b, uint8_t b_len)
{
    return a_len == b_len && memcmp(a, b, a_len) == 0;
}

bool urdos_sems_domain_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *platform, uint8_t *index)
{
    urdos_fs *fs;
    uint8_t k;

    /* The platform's domains first (the ISD-A and what a script created under it), then the enabled profile's; by the whole AID. */
    for (k = 0u; k < 2u; k++) {
        fs = urdos_domain_fs(card, k == 0u);
        if (fs != NULL && urdos_sd_by_aid(fs, aid, aid_len, index)) {
            *platform = k == 0u;
            return true;
        }
    }
    return false;
}

bool urdos_sems_applet_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_applet_record *out)
{
    uint8_t k;
    uint8_t i;
    uint16_t owner = 0u;

    for (k = 0u; card->applet_rt != NULL && k < 2u; k++) {
        if (!urdos_sd_load_owner(card, k == 0u, &owner)) {
            continue;
        }
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            if (urdos_applet_rt_applet_at(card, owner, i, out) && same(out->aid, out->aid_len, aid, aid_len)) {
                return true;
            }
        }
    }
    return false;
}

bool urdos_sems_load_file_find(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_load_file_record *out)
{
    uint8_t k;
    uint8_t i;
    uint16_t owner = 0u;

    for (k = 0u; card->applet_rt != NULL && k < 2u; k++) {
        const urdos_area *area;

        if (!urdos_sd_load_owner(card, k == 0u, &owner) || (area = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE)) == NULL) {
            continue;
        }
        for (i = 0u; i < URDOS_LOAD_FILES_MAX; i++) {
            if (urdos_applet_rt_load_file_at(area, i, out) && same(out->aid, out->aid_len, aid, aid_len)) {
                return true;
            }
        }
    }
    return false;
}

uint8_t urdos_sems_instances_of(urdos_card *card, const uint8_t *elf, uint8_t elf_len, const uint8_t *holder)
{
    urdos_applet_record a;
    urdos_sems_owner o;
    uint8_t k;
    uint8_t i;
    uint8_t n = 0u;
    uint16_t owner = 0u;

    for (k = 0u; card->applet_rt != NULL && k < 2u; k++) {
        if (!urdos_sd_load_owner(card, k == 0u, &owner)) {
            continue;
        }
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            if (!urdos_applet_rt_applet_at(card, owner, i, &a) || !same(a.load_file_aid, a.load_file_aid_len, elf, elf_len)) {
                continue;
            }
            if (holder == NULL || (urdos_sems_owner_find(urdos_sems_fs(card), a.aid, a.aid_len, &o) &&
                                   urdos_same_octets(o.holder, holder, URDOS_SEMS_HOLDER_LEN))) {
                n++;
            }
        }
    }
    return n;
}

/* ---- the Target (clauses 4.7.1.1, 4.7.1.2) ---- */

void urdos_sems_target_drop(urdos_card *card)
{
    urdos_sems_ram *s = &card->sems;

    if (s->target) {
        /*
         * Clause 4.7.1.2: "the Application currently selected on the virtual I/O interface becomes deselected": what the
         * domain kept for its selection goes (a GET STATUS's next occurrence, a personalization session, a load begun
         * through it), as at the end of a selection on a channel.
         */
        urdos_sd_status_forget(card, s->target_index, s->target_platform);
        if (card->load.perso.active && card->load.perso.transport == (uint8_t)URDOS_SD_BY_SEMS) {
            urdos_sd_personalization_end(card);
        }
        if (card->load.active && card->load.transport == (uint8_t)URDOS_SD_BY_SEMS) {
            urdos_sd_load_clear(card);
        }
        urdos_sd_perso_command(card, card->channel, (int)URDOS_RAM_COUNT);
    }
    s->target = false;
    s->target_platform = false;
    s->target_index = 0u;
    s->target_aid_len = 0u;
    memset(s->target_aid, 0, sizeof(s->target_aid));
}

/* What clause 4.7.1.2 asks of a domain on the virtual I/O, for urdos_sems_forward_check. */
static void forward_of(urdos_card *card, bool platform, uint8_t index, urdos_sems_forward *f)
{
    urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_sems_owner o;
    uint8_t associated = 0u;
    urdos_sd sd;

    memset(f, 0, sizeof(*f));
    /* "The Receiving Entity (on the physical I/O interface) is either SEMS Application or SEMS Updater". */
    f->from_sems = urdos_sems_selected(&card->sel);
    f->selected = card->sems.target;
    f->registered = fs != NULL && urdos_sd_read(fs, index, &sd);
    /* "its Application Life Cycle state equals SELECTABLE": a domain's is SELECTABLE or PERSONALIZED, not LOCKED (urdos/domain.h). */
    f->selectable = f->registered && urdos_domain_selectable(sd.life_cycle);
    f->security_domain = true;
    f->created_by_script = f->registered && urdos_sems_owner_find(urdos_sems_fs(card), sd.aid, sd.aid_len, &o) &&
                           (o.what == (uint8_t)URDOS_SEMS_OWNED_SD || o.what == (uint8_t)URDOS_SEMS_OWNED_AMSD);
    f->associated = platform && urdos_sems_present(urdos_sems_fs(card), NULL, &associated) && associated == index;
}

/* Clause 4.7.1.2 on the Target now (its record may have changed since SEMS_SELECT). */
static urdos_sw target_check(urdos_card *card)
{
    urdos_sems_forward f;

    forward_of(card, card->sems.target_platform, card->sems.target_index, &f);
    return urdos_sems_forward_check(&f);
}

/* Key-DEK on the virtual I/O: none ("decryptData may throw an exception", page 49): sensitive data in clear is refused by its handler. */
static bool no_dek(void *ctx, uint8_t key_version, uint8_t *data, size_t len)
{
    (void)ctx;
    (void)key_version;
    (void)data;
    (void)len;
    return false;
}

urdos_sw urdos_sems_vio_forward(urdos_card *card, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, const uint8_t *about,
                            uint8_t about_len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_ram_command row = urdos_ram_command_of(ins, p1, p2);
    urdos_sd_handler *handler = row != URDOS_RAM_COUNT ? urdos_domain_handler((int)row) : NULL;
    /* MANAGE ELF UPGRADE (GP Amendment H v1.1 clause 4.1), a domain's command with no row of Table 8.1, as card.c has it. */
    if (row == URDOS_RAM_COUNT && ins == URDOS_ELF_INS && urdos_elf_upgrade_on()) {
        handler = urdos_domain_handler((int)URDOS_DOMAIN_ROW_ELF_UPGRADE);
    }
    urdos_command cmd;
    urdos_response resp;
    urdos_sd_call call;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    /* "The OPEN shall return '6999' if no Application selection took place beforehand through the SEMS_SELECT". */
    sw = target_check(card);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (len > 255u || room == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = (uint8_t)(cla | CLA_SECURE_MESSAGING);
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = len != 0u ? data : NULL;
    cmd.data_len = (uint16_t)len;
    /*
     * The domain's own policy, as on a channel (core/src/domain.c urdos_cmd_domain): a row it has no handler for '6D00';
     * the CASD answers GET DATA alone. Both are the Target's answers, carried back in the response (clause 6.2.6.2).
     */
    if (handler == NULL) {
        *target_sw = URDOS_SW_INS_NOT_SUPPORTED;
    } else if (urdos_casd_is(card, s->target_platform, s->target_index) && row != URDOS_RAM_GET_DATA_CASE_2 && row != URDOS_RAM_GET_DATA_CASE_4) {
        *target_sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (*target_sw != 0u) {
        return URDOS_SW_OK;
    }
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SEMS;
    call.domain = s->target_index;
    call.platform = s->target_platform;
    call.key_domain = s->target_index;
    call.key_version = 0u;
    /*
     * Clause 4.7.1.2: AUTHENTICATED || C_MAC || C_DECRYPTION for a Target that trusts the script, NO_SECURITY_LEVEL
     * otherwise; clause 7.4.2: "If they are not identical, the security level shall be considered NO_SECURITY_LEVEL"
     * for an Application the CAPDU names (`about`).
     */
    call.level = urdos_sems_security_level(card, s->target_aid, s->target_aid_len);
    if (about != NULL && about_len != 0u && !urdos_sems_trusts(card, about, about_len)) {
        call.level = 0u;
    }
    call.decrypt_sensitive = no_dek;
    call.ctx = card;
    /* What Table 6-7's '44' holds beside the status word in one response of 256 octets. */
    call.response_room = (uint16_t)(room > URDOS_SEMS_GET_DATA_CHUNK ? URDOS_SEMS_GET_DATA_CHUNK : room);
    /* GPCS v2.4 clause 11.1.5.1 and 11.4.2.2, as card.c and the RAM hold them: the sequences a command of another row ends. */
    urdos_sd_perso_command(card, card->channel, (int)row);
    if (row != URDOS_RAM_GET_STATUS) {
        urdos_sd_status_forget(card, s->target_index, s->target_platform);
    }
    resp.buf = out;
    resp.len = 0u;
    sw = handler(card, &call, &cmd, &resp);
    *out_len = resp.len <= call.response_room ? resp.len : 0u;
    /* "After the selected Application has processed the CAPDU and placed the RAPDU, the OPEN shall clear the non-filled part of the APDU buffer". */
    memset(&out[*out_len], 0, room - *out_len);
    /* Clause 6.2.6.1: a Target that chains its response gives "only the first RAPDU, followed by SW '6310'". */
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = URDOS_SEMS_SW_FORWARD;
    }
    *target_sw = sw;
    return URDOS_SW_OK;
}

/* ---- SEMS_SELECT (clause 7.3) ---- */

urdos_sw urdos_sems_cmd_select(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_applet_record a;
    urdos_sems_forward f;
    bool platform = false;
    uint8_t index = 0u;
    urdos_sw sw;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Table 7-3: Logical Channel ID (RFU), Application Selection Options (the SELECT's P2), the AID's length, the AID (5..16). */
    if (len < 3u || v[2] < AID_MIN || v[2] > AID_MAX || len != 3u + v[2]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 6-10's P2 of a SELECT by name, return FCI, first or next: no other is a selection the OPEN makes. */
    if ((v[1] & 0xF1u) != 0x00u || (v[1] & 0x0Cu) != 0x00u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* "if a new Target Application is selected via SEMS_SELECT command processing ... becomes deselected". */
    urdos_sems_target_drop(card);
    /* Clause 7.3.2: "the OPEN shall check that the Application ... is present on the SE"; Table 7-4 '6A82'. */
    if (!urdos_sems_domain_find(card, &v[3], v[2], &platform, &index)) {
        /* An applet is present but not selected on the virtual I/O (UD-10): Table 7-4 '6999' "Application not selected". */
        return urdos_sems_applet_find(card, &v[3], v[2], &a) ? URDOS_SEMS_SW_NOT_SELECTED : URDOS_SW_FILE_NOT_FOUND;
    }
    /* "The Application ... shall be selectable", and clause 4.7.1.2's domain rule: '6999', "Application not selected". */
    forward_of(card, platform, index, &f);
    f.selected = true;
    sw = urdos_sems_forward_check(&f);
    if (sw != URDOS_SW_OK) {
        return URDOS_SEMS_SW_NOT_SELECTED;
    }
    s->target = true;
    s->target_platform = platform;
    s->target_index = index;
    s->target_aid_len = v[2];
    memcpy(s->target_aid, &v[3], v[2]);
    return URDOS_SW_OK;
}

/* ---- SEMS_APDU (clause 7.4) ---- */

/* The LV at `at` of an INSTALL's data field (GPCS v2.4 Table 11-43: lengths of one octet for the AIDs). */
static bool lv(const uint8_t *d, size_t len, size_t *at, const uint8_t **v, uint8_t *v_len)
{
    if (*at >= len || (size_t)d[*at] > len - *at - 1u) {
        return false;
    }
    *v_len = d[*at];
    *v = &d[*at + 1u];
    *at += 1u + d[*at];
    return true;
}

/*
 * "the target AID indicated in that APDU": an INSTALL's third LV (the Application's AID, Tables 11-47 to 11-49), GET
 * STATUS's '4F' of its search criteria (Table 11-33), SET STATUS's data field (Table 11-79). False when the field does
 * not parse; an AID of another length than 5 to 16 octets is held by holder_or_policy, as no owner record and no '4D'
 * names one (urdos_sems_owner_put, urdos_sems_policy).
 */
static bool target_aid_of(uint8_t ins, const uint8_t *d, size_t len, const uint8_t **aid, uint8_t *aid_len)
{
    size_t at = 0u;
    uint8_t k;

    if (ins == INS_INSTALL) {
        for (k = 0u; k < 3u; k++) {
            if (!lv(d, len, &at, aid, aid_len)) {
                return false;
            }
        }
    } else if (ins == INS_GET_STATUS) {
        while (at + 2u <= len && d[at] != TAG_AID) {
            at += 2u + d[at + 1u];
        }
        if (at + 2u > len) {
            return false;
        }
        at++;
        if (!lv(d, len, &at, aid, aid_len)) {
            return false;
        }
    } else {
        *aid = d;
        *aid_len = (uint8_t)(len > AID_MAX ? 0u : len);
    }
    return true;
}

/* Clause 7.4.2: the AID is an Application of the holder, or a '4D' of the chain gives it the privilege `policy` (Table 4-8). */
static bool holder_or_policy(urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint8_t policy)
{
    urdos_sems_rights r;
    urdos_sems_owner o;

    if (urdos_sems_owner_find(urdos_sems_fs(card), aid, aid_len, &o) && o.what != (uint8_t)URDOS_SEMS_OWNED_ELF &&
        urdos_same_octets(o.holder, card->sems.holder, URDOS_SEMS_HOLDER_LEN)) {
        return true;
    }
    urdos_sems_rights_of(card, &r);
    return (urdos_sems_policy(&r, aid, aid_len) & policy) != 0u;
}

urdos_sw urdos_sems_cmd_apdu(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_apdu_row row;
    const uint8_t *data = NULL;
    const uint8_t *aid = NULL;
    uint8_t aid_len = 0u;
    size_t data_len = 0u;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    /*
     * Table 7-5: Logical Channel ID (RFU), then the APDU: CLA INS P1 P2, with Le, with Lc and C-DATA, with both. A fifth
     * octet alone is Le; more is Lc, its data, and at most one octet of Le after them.
     */
    if (len < 5u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (len > 6u) {
        data_len = v[5];
        data = &v[6];
        if (data_len == 0u || (len != 6u + data_len && len != 7u + data_len)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    /* Clause 4.7.1.2: the Target first ('6999' without a selection, '6985' for one that no longer holds). */
    sw = target_check(card);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* MANAGE ELF UPGRADE in or outside a SEMS_BEGIN_MANAGE_ELF_UPGRADE block (clauses 7.4.2, 7.19.1; core/src/sems_elf.c). */
    if (v[2] == URDOS_ELF_INS) {
        return urdos_sems_elf_apdu(card, v[1], v[3], v[4], data, data_len, out, room, out_len, target_sw);
    }
    card->sems.elf_start_more = false;
    row = urdos_sems_apdu_row_of(v[2], v[3]);
    switch (urdos_sems_apdu_rule_of(row)) {
    case URDOS_SEMS_APDU_REFUSED:
    case URDOS_SEMS_APDU_NOT_AT_SD:
        /* Table 7-6: "Unauthorized APDU is given as parameter" (every Target here is a Security Domain, UD-10). */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    case URDOS_SEMS_APDU_INSTALL_RIGHT:
        if (!target_aid_of(v[2], data, data_len, &aid, &aid_len) || !holder_or_policy(card, aid, aid_len, URDOS_SEMS_POLICY_INSTALL)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        break;
    case URDOS_SEMS_APDU_STATUS_RIGHT:
        if (!target_aid_of(v[2], data, data_len, &aid, &aid_len) || !holder_or_policy(card, aid, aid_len, URDOS_SEMS_POLICY_STATUS)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        break;
    case URDOS_SEMS_APDU_AFTER_BEGIN:
        /* urdos_sems_elf_apdu above takes every MANAGE ELF UPGRADE; this row is not reached. */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    default:
        break;
    }
    return urdos_sems_vio_forward(card, v[1], v[2], v[3], v[4], data, data_len, aid, aid_len, out, room, out_len, target_sw);
}
