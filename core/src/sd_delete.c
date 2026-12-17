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
 * UrdOS: DELETE in every form of GlobalPlatform Card Specification v2.4 ("GPCS") clause 11.2 (pages
 * 171 to 174), written once against urdos_sd_call for both transports (TS 102 226 v19 Table 8.1).
 *
 * The forms are Table 11-22's: an Application, a supplementary security domain or an Executable Load File
 * (P2 '00', clauses 9.5.1 and 9.5.2, pages 130 to 133), an Executable Load File and its Applications (P2
 * '80', clause 9.5.3, pages 134 and 135), a security domain hierarchy (P2 '40', Cumulative Delete, clause
 * 9.5.4, pages 136 to 138) and Security Domain Self-Removal (P2 '20', clause 9.5.5, page 139); and DELETE
 * [key] (Table 11-24). The status words are the Common Implementation Configuration v2.1 ("CIC") clause
 * 5.3's (pages 40 to 42); the domains' policies its clause 3.3.1.3 (Table 3-5); the deletion of objects,
 * instances and load files the applet runtime's (urdos/applet_rt.h urdos_applet_rt_applet_delete).
 *
 * Every refusal is decided before the first write ("If the OPEN determines that any of the above verification steps have
 * failed, the OPEN shall not initiate the delete process", page 131); what is deleted goes in the command's transaction,
 * so a power cut leaves it whole or not begun, which is stronger than page 131's "at least the updates to the
 * GlobalPlatform Registry shall complete in a subsequent Card Session". A write the storage refuses after another dooms
 * the transaction.
 *
 * Delegated Management's Delete Token and Delete Receipt ('9E' and 'B6' at a domain without the privilege:
 * "rejected with a response of '6A88' or '6A80'", CIC clause 5.3.2.3.1; this card answers '6A80'). GPC1-17:
 * chaining (P1 b8, CIC clause 5.3.2.1: "bit 8 of this parameter may be used to indicate that command chaining is
 * being used"), the parts put together by core/src/sd_chain.c; b7 to b1 are RFU (Table 11-21), '6A86'. Not built:
 * an Executable Load File "Logically Deleted with References" (clause 9.5.4.1: the registry keeps LOADED only,
 * the runtime's registry), so a hierarchy whose load file another hierarchy imports is refused, and so is one
 * whose objects another holds a reference to (the runtime refuses where page 137 resets the reference to null).
 */
#include <string.h>

#include "urdos/elf_upgrade.h"
#include "ara_card.h"
#include "ara_install.h"
#include "sd_chain.h"
#include "sd_key.h"
#include "sd_load.h"
#include "urdos/applet_rt.h"
#include "token.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"

#define MNO_SD 0u
#define AID_MIN 5u
#define AID_MAX 16u
/* Table 11-22 (page 172). */
#define P2_OBJECT 0x00u
#define P2_AND_RELATED 0x80u
#define P2_HIERARCHY 0x40u
#define P2_SELF_REMOVAL 0x20u
/* Tables 11-23 and 11-24 as urdos/package.h writes them. */
#define DER_APPLICATION 0x40u
#define TAG_AID URDOS_DER_TAG(DER_APPLICATION, 15u)                /* '4F' */
#define TAG_CONTROL_REFERENCE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 22u) /* 'B6' */
#define TAG_DELETE_TOKEN URDOS_DER_TAG(URDOS_DER_CONTEXT, 30u)     /* '9E' */
#define TAG_KEY_ID URDOS_DER_TAG(URDOS_DER_PRIVATE, 16u)           /* 'D0' */
#define TAG_KEY_VERSION URDOS_DER_TAG(URDOS_DER_PRIVATE, 18u)      /* 'D2' */
/* The key identifiers of a key set (urdos/sd.h: '01' to '03'). */
#define KEY_ID_FIRST 1u
/* urdos/applet_rt.h's urdos_applet_rt_applet_delete: no load file with the instances. */
#define NO_LOAD_FILE 0xFFu
/* The most a hierarchy deletion takes of the owner's objects (a set of domains is URDOS_SD_MAX). */
#define FILES_MAX URDOS_LOAD_FILES_MAX

/* ---- the data field ---- */

typedef struct {
    bool aid_given;
    const uint8_t *aid;
    uint8_t aid_len;
    bool key_id_given;
    uint8_t key_id;
    bool key_version_given;
    uint8_t key_version;
    bool delegated;     /* 'B6' or '9E' */
    /* The token ('9E'), where it begins (Table C-9: the token is over what is before it), the 'B6' template. */
    const uint8_t *token;
    size_t token_len;
    size_t token_at;
    const uint8_t *crt;
    size_t crt_len;
} delete_data;

/* Table 11-23 or Table 11-24, BER-TLV; false for anything else, a tag twice, or a value of another length. */
static bool data_read(const uint8_t *d, size_t len, delete_data *x)
{
    size_t at = 0u;
    urdos_der_item item;
    urdos_der_in_status s;

    memset(x, 0, sizeof(*x));
    if (d == NULL || len == 0u) {
        return false;
    }
    while ((s = urdos_der_in_next(d, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_AID) {
            if (x->aid_given || item.length < AID_MIN || item.length > AID_MAX) {
                return false;
            }
            x->aid_given = true;
            x->aid = item.value;
            x->aid_len = (uint8_t)item.length;
        } else if (item.tag == TAG_KEY_ID || item.tag == TAG_KEY_VERSION) {
            bool *given = (item.tag == TAG_KEY_ID) ? &x->key_id_given : &x->key_version_given;

            if (*given || item.length != 1u) {
                return false;
            }
            *given = true;
            if (item.tag == TAG_KEY_ID) {
                x->key_id = item.value[0];
            } else {
                x->key_version = item.value[0];
            }
        } else if (item.tag == TAG_CONTROL_REFERENCE || item.tag == TAG_DELETE_TOKEN) {
            /* Table 11-23: 'B6' after the AID, '9E' last, each once. */
            if ((item.tag == TAG_CONTROL_REFERENCE && (x->crt != NULL || x->token != NULL)) || (item.tag == TAG_DELETE_TOKEN && x->token != NULL) ||
                !x->aid_given) {
                return false;
            }
            x->delegated = true;
            if (item.tag == TAG_DELETE_TOKEN) {
                x->token = item.value;
                x->token_len = item.length;
                x->token_at = (size_t)(item.whole - d);
            } else {
                x->crt = item.whole;
                x->crt_len = item.whole_length;
            }
        } else {
            return false;
        }
    }
    if (s != URDOS_DER_IN_END) {
        return false;
    }
    /* One of the two forms: an AID (Table 11-23) or a key (Table 11-24), not both, not neither. */
    return x->aid_given != (x->key_id_given || x->key_version_given);
}

/* ---- DELETE [key] ---- */

/*
 * GPCS v2.4 clause 11.2.2.3.2 (page 173): "A single key is deleted when both the Key Identifier ('D0')
 * and the Key Version Number ('D2') are provided ... Multiple keys may be deleted if one of these values
 * is omitted (i.e. all keys with the specified Key Identifier or Key Version Number)". Every option is
 * built: 'D2' alone the whole set, 'D0' alone that key of every set of the domain, both the one key.
 * '6A88' when there is no such key. The keys that are no AES key set's (the key records, urdos/sd.h:
 * RSA, ECC, the versions of CIC v2.1 Table 4-2) are keys of the domain too, deleted by the same options.
 */
static urdos_sw delete_records(urdos_card *card, urdos_fs *fs, uint8_t domain, const delete_data *x, bool *found)
{
    uint8_t version = 0u;
    uint8_t id = 0u;

    while (urdos_sd_record_next(fs, domain, &version, &id)) {
        if ((x->key_version_given && version != x->key_version) || (x->key_id_given && id != x->key_id)) {
            continue;
        }
        if (urdos_sd_record_delete(fs, domain, version, id) != URDOS_FS_OK) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        *found = true;
    }
    return URDOS_SW_OK;
}

static urdos_sw delete_keys(urdos_card *card, urdos_fs *fs, uint8_t domain, const delete_data *x)
{
    unsigned version;
    bool found = false;
    bool sets = !x->key_id_given || (x->key_id >= KEY_ID_FIRST && x->key_id < KEY_ID_FIRST + URDOS_SD_KEYS);
    urdos_sw sw;

    if (x->key_version_given && !urdos_sd_keyset_version(x->key_version) && !urdos_sd_record_version(x->key_version)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    sw = delete_records(card, fs, domain, x, &found);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    for (version = 0u; sets && version <= 0xFFu; version++) {
        urdos_sd_keyset set;
        unsigned k;
        bool any = false;

        if ((x->key_version_given && version != x->key_version) || !urdos_sd_keyset_version((uint8_t)version) ||
            !urdos_sd_keyset_present(fs, domain, (uint8_t)version) || !urdos_sd_keyset_read(fs, domain, (uint8_t)version, &set)) {
            continue;
        }
        if (x->key_id_given) {
            urdos_sd_key *key = &set.keys[x->key_id - KEY_ID_FIRST];

            if (key->type == 0u) {
                urdos_wipe(&set, sizeof(set));
                continue;
            }
            urdos_wipe(key, sizeof(*key));
        } else {
            urdos_wipe(set.keys, sizeof(set.keys));
        }
        for (k = 0u; k < URDOS_SD_KEYS; k++) {
            any = any || set.keys[k].type != 0u;
        }
        found = true;
        /* A set none of whose keys is left is no key set: cleared in place (urdos/sd.h). */
        if (any ? urdos_sd_keyset_write(fs, domain, (uint8_t)version, &set) != URDOS_FS_OK
                : !urdos_sd_keyset_clear(fs, domain, (uint8_t)version)) {
            urdos_wipe(&set, sizeof(set));
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        urdos_wipe(&set, sizeof(set));
        /* A276: the Default Key Set deleted whole takes its mark with it (CIC v2.1 clause 3.2.5.4, page 26). */
        if (!any) {
            sw = urdos_sd_default_forget(card, fs, domain, (uint8_t)version);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
        }
    }
    return found ? URDOS_SW_OK : URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

/* ---- what the receiving domain may delete ---- */

typedef struct {
    urdos_card *card;
    const urdos_sd_call *call;
    urdos_fs *fs;
    urdos_sd me;
    bool owner_known;
    uint16_t owner;
    urdos_area *pkg;
} ctx;

static bool holds(const urdos_sd *sd, urdos_privilege p)
{
    return urdos_privilege_held(sd->privileges, (uint32_t)p);
}

/* Whether a domain is selected on a logical channel other than the current one (page 128: "If the Application is selected on another logical channel this Application cannot be deleted"). */
static bool selected_elsewhere(const urdos_card *card, bool platform, uint8_t index)
{
    uint8_t c;

    for (c = 0u; c < URDOS_CHANNELS_MAX; c++) {
        if (c != card->channel && (card->channels_open & (1u << c)) != 0u && card->channels[c].application == (uint8_t)URDOS_APPLICATION_SD &&
            card->channels[c].domain == index && card->channels[c].domain_platform == platform) {
            return true;
        }
    }
    return false;
}

/*
 * GPCS v2.4 clauses 9.5.1 and 9.5.2: the domain performing the deletion "is the associated Security Domain of the
 * Application being deleted, or ... has Global Delete privilege. Otherwise ... check that the Security Domain associated
 * with the Application accepts this deletion" (CIC v2.1 clause 3.3.1.3, its '83').
 */
static bool may_delete(const ctx *c, uint8_t associated)
{
    urdos_sd_install_params p;

    if (associated == c->call->domain || holds(&c->me, URDOS_PRIV_GLOBAL_DELETE)) {
        return true;
    }
    if (!urdos_sd_install_params_read(c->fs, associated, !c->call->platform && associated == MNO_SD, &p)) {
        return false;
    }
    return urdos_sd_accepts(c->fs, c->call->platform, associated, c->call->domain, p.accept_deletion);
}

/* The index of the domain of an AID on the file system; false for none. */
static bool domain_of(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, uint8_t *index)
{
    urdos_sd sd;

    return urdos_sd_by_aid(fs, aid, aid_len, index) && urdos_sd_read(fs, *index, &sd) && sd.aid_len == aid_len;
}

/*
 * GPCS v2.4 clause 9.5.1: "Re-assign the Application's privileges (if any) to the Issuer Security Domain as defined in
 * section 6.6.2" (Card Reset: "If the application with the Card Reset privilege is deleted, the privilege is
 * reassigned to the Issuer Security Domain"); CIC v2.1 page 41: "This change shall be reflected in ISD privilege bytes".
 */
static bool card_reset_back(const ctx *c, const uint8_t privileges[3])
{
    urdos_sd mno;

    if (c->call->platform || (privileges[0] & 0x04u) == 0u || !urdos_sd_read(c->fs, MNO_SD, &mno)) {
        return true;
    }
    mno.privileges[0] = (uint8_t)(mno.privileges[0] | 0x04u);
    return urdos_sd_write(c->fs, MNO_SD, &mno);
}

/* The runtime's status of a refused deletion as DELETE answers it (CIC v2.1 page 41: "still being referenced ... '6985'"). */
static urdos_sw delete_answer(urdos_applet_delete_status st)
{
    switch (st) {
    case URDOS_APPLET_DELETE_OK:
        return URDOS_SW_OK;
    case URDOS_APPLET_DELETE_ACTIVE:
    case URDOS_APPLET_DELETE_REFERENCED:
    case URDOS_APPLET_DELETE_STATIC:
    case URDOS_APPLET_DELETE_REACHABLE:
    case URDOS_APPLET_DELETE_DEPENDENT:
    case URDOS_APPLET_DELETE_BUSY:
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    case URDOS_APPLET_DELETE_PARAMETER:
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    default:
        /* The heap or the storage: "Memory failure" (Table 11-26). */
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
}

/* Whether another load file of the owner imports the one at `place` (CIC v2.1 page 40). */
static bool imported(ctx *c, uint8_t place, bool *damaged)
{
    uint16_t importers = 0u;

    *damaged = false;
    /* The runtime's answer (urdos/applet_rt.h): one bit for each load file of the owner that imports it. */
    if (!urdos_applet_rt_load_file_importers(c->card, c->pkg, place, &importers)) {
        *damaged = true;
        return false;
    }
    return importers != 0u;
}

/*
 * The load file at `place` deleted with no instance left of it: through the runtime's CAP file deletion over the owner's
 * heap (its static data and what is reached from nothing but it), or, where the owner has no
 * heap, from the registry alone after the dependents' check, there being no object of it anywhere.
 */
static urdos_sw delete_file(ctx *c, uint8_t place)
{
    urdos_area *heap = urdos_applet_rt_area(c->card, c->owner, URDOS_AREA_HEAP);
    bool damaged = false;

    if (heap != NULL && urdos_applet_rt_runs(c->card->applet_rt)) {
        if (imported(c, place, &damaged) || damaged) {
            return damaged ? URDOS_SW_EXEC_MEMORY_PROBLEM : URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        return delete_answer(urdos_applet_rt_load_file_delete(c->card, c->owner, heap, c->pkg, place));
    }
    if (imported(c, place, &damaged)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (damaged) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    switch (urdos_applet_rt_load_file_remove(c->pkg, place)) {
    case URDOS_LOAD_FILE_OK:
        return URDOS_SW_OK;
    case URDOS_LOAD_FILE_ERR_PARAMETER:
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
}

/* The applet instances of the owner made from the load file `elf` (its AID), into `out`; their count, or -1 past the bound. */
static int instances_of(ctx *c, const uint8_t *elf, uint8_t elf_len, urdos_applet_record *scratch, uint16_t *out, uint8_t max)
{
    uint8_t i;
    int n = 0;

    for (i = 0u; c->owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(c->card, c->owner, i, scratch) && scratch->load_file_aid_len == elf_len &&
            memcmp(scratch->load_file_aid, elf, elf_len) == 0) {
            if (n >= (int)max) {
                return -1;
            }
            out[n++] = scratch->instance;
        }
    }
    return n;
}

/* Whether an applet instance, or a domain other than `except`, of the file system is associated with the domain `index`. */
static bool has_associated(ctx *c, uint8_t index, const urdos_sd *sd)
{
    urdos_applet_record e;
    urdos_rfm rfm;
    urdos_sd other;
    uint8_t i;

    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (i != index && urdos_sd_read(c->fs, i, &other) && other.associated == index) {
            return true;
        }
        if (urdos_rfm_read(c->fs, i, &rfm) && rfm.sd == index) {
            return true;
        }
    }
    for (i = 0u; c->pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        urdos_load_file_record f;

        if (urdos_applet_rt_load_file_at(c->pkg, i, &f) && f.sd_aid_len == sd->aid_len && memcmp(f.sd_aid, sd->aid, sd->aid_len) == 0) {
            return true;
        }
    }
    for (i = 0u; c->owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(c->card, c->owner, i, &e) && e.sd_aid_len == sd->aid_len && memcmp(e.sd_aid, sd->aid, sd->aid_len) == 0) {
            return true;
        }
    }
    /* An instance of the resident ARA is associated with a domain of its file system by index. */
    for (i = 0u; i < URDOS_ARA_APPS; i++) {
        urdos_ara a;

        if (urdos_ara_read(c->fs, i, &a) && a.sd == index) {
            return true;
        }
    }
    return false;
}

/*
 * An instance of the resident ARA deleted as an application (GPCS v2.4 clause 9.5.1), its rules with
 * it (SEAC clause 2.2.1: "all the rules stored to that ARA-C will be deleted"). Not while it is
 * selected on another channel (page 128), and by its associated domain or one that may delete for it.
 */
static urdos_sw delete_ara(ctx *c, const urdos_ara_env *env, uint8_t index)
{
    urdos_ara a;
    uint8_t ch;

    if (!urdos_ara_read_at(env, index, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!may_delete(c, a.sd)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
        if (ch != c->card->channel && (c->card->channels_open & (1u << ch)) != 0u && c->card->channels[ch].application == (uint8_t)URDOS_APPLICATION_ARA &&
            c->card->channels[ch].domain == index) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (urdos_ara_delete(env, index) != URDOS_SW_OK) {
        urdos_tx_doom(urdos_card_tx(c->card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/* ---- P2 '00' and '80' ---- */

static urdos_sw delete_domain(ctx *c, uint8_t index, const urdos_sd *sd)
{
    urdos_fs_error e;

    /*
     * CIC v2.1 page 41: "If the AID ... references the Issuer Security Domain, then a response of '6A88' or '6985'" (the
     * MNO-SD; the ISD-A is the platform's own); a domain does not delete itself but by Self-Removal; "if ... the
     * Supplementary Security Domain has the Mandated DAP Verification privilege, then the Security Domain is not deleted
     * and a response of '6985'"; GPCS v2.4 clause 9.5.1: "If a Security Domain is being deleted, determine that none of
     * the Applications or Executable Load Files present in the card are associated with this Security Domain".
     */
    /*
     * On the platform a Supplementary Security Domain a SEMS script made, by the DELETE the SEMS
     * Application generates (GP Amendment I v1.2 clause 7.10: "shall generate a DELETE APDU command");
     * its keys go with its record, each object wiped where it lies (urdos_sd_remove). Any other platform
     * domain, and any DELETE of one on another transport, is refused ('6985', register page UD-23).
     */
    bool script_ssd = c->call->platform && c->call->transport == URDOS_SD_BY_SEMS && urdos_sd_platform_ssd(c->card, index);

    if ((c->call->platform && !script_ssd) || index == MNO_SD || index == c->call->domain || holds(sd, URDOS_PRIV_MANDATED_DAP_VERIFICATION) ||
        selected_elsewhere(c->card, c->call->platform, index) || has_associated(c, index, sd)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!may_delete(c, sd->associated)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    e = urdos_sd_remove(c->fs, index);
    if (e != URDOS_FS_OK || !card_reset_back(c, sd->privileges)) {
        urdos_tx_doom(urdos_card_tx(c->card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

static urdos_sw delete_applet(ctx *c, const urdos_applet_record *a)
{
    uint8_t assoc = 0u;
    bool uninstalled = false;
    urdos_applet_delete_status st;

    if (!domain_of(c->fs, a->sd_aid, a->sd_aid_len, &assoc) || !may_delete(c, assoc)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (urdos_applet_rt_applet_active(c->card, c->owner, a->instance, c->card->channel)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    st = (urdos_applet_delete_status)urdos_applet_rt_applet_delete(c->card, c->owner, &a->instance, 1u, NO_LOAD_FILE, &uninstalled);
    if (st != URDOS_APPLET_DELETE_OK) {
        /* urdos/applet_rt.h: after an uninstall method ran the caller aborts, so every object of the applet stays as it was. */
        if (uninstalled) {
            urdos_tx_doom(urdos_card_tx(c->card));
        }
        return delete_answer(st);
    }
    if (!card_reset_back(c, a->privileges)) {
        urdos_tx_doom(urdos_card_tx(c->card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

static urdos_sw delete_load_file(ctx *c, uint8_t place, const urdos_load_file_record *f, bool related)
{
    urdos_applet_record scratch;
    uint16_t instances[URDOS_APPLET_DELETE_INSTANCES_MAX];
    uint8_t assoc = 0u;
    int n;
    uint8_t i;

    /* CIC v2.1 clause 5.3.1: the platform's API libraries are not deleted: none is in a registry. */
    if (!domain_of(c->fs, f->sd_aid, f->sd_aid_len, &assoc) || !may_delete(c, assoc)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    n = instances_of(c, f->aid, f->aid_len, &scratch, instances, URDOS_APPLET_DELETE_INSTANCES_MAX);
    if (n < 0) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* CIC v2.1 page 40: an Executable Load File alone "All Applications instantiated from the Executable Load File have been previously deleted". */
    if (n > 0 && !related) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (n == 0) {
        return delete_file(c, place);
    }
    /* Clause 9.5.3: each related Application "the associated Security Domain of each ... or ... Global Delete", or its acceptance. */
    for (i = 0u; i < (uint8_t)n; i++) {
        uint8_t k;

        for (k = 0u; k < URDOS_APPLET_INSTANCES_MAX; k++) {
            if (urdos_applet_rt_applet_at(c->card, c->owner, k, &scratch) && scratch.instance == instances[i]) {
                break;
            }
        }
        if (k == URDOS_APPLET_INSTANCES_MAX || !domain_of(c->fs, scratch.sd_aid, scratch.sd_aid_len, &assoc) || !may_delete(c, assoc) ||
            urdos_applet_rt_applet_active(c->card, c->owner, scratch.instance, c->card->channel)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    {
        bool uninstalled = false;
        urdos_applet_delete_status st = (urdos_applet_delete_status)urdos_applet_rt_applet_delete(c->card, c->owner, instances, (uint8_t)n, place, &uninstalled);

        if (st != URDOS_APPLET_DELETE_OK && uninstalled) {
            urdos_tx_doom(urdos_card_tx(c->card));
        }
        return delete_answer(st);
    }
}

/* ---- P2 '40' and '20': a hierarchy (Cumulative Delete) ---- */

/* The domains of the hierarchy below and with `root` (GPCS v2.4 clause 7.2), as a bit set of indices. */
static uint32_t hierarchy_of(const urdos_fs *fs, uint8_t root)
{
    uint32_t set = 1u << root;
    uint8_t i;

    for (i = 0u; i < URDOS_SD_MAX; i++) {
        urdos_sd sd;

        if (i != root && urdos_sd_read(fs, i, &sd) && urdos_sd_is_ancestor(fs, root, i)) {
            set |= 1u << i;
        }
    }
    return set;
}

/* Whether an AID names a domain of `set`. */
static bool in_set(const urdos_fs *fs, uint32_t set, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t index = 0u;

    return domain_of(fs, aid, aid_len, &index) && (set & (1u << index)) != 0u;
}

/*
 * Clause 9.5.4 (pages 136 and 137) for the domain `root` and everything below it: "Deleting all Applications created
 * from Executable Load Files present in that hierarchy ... even if such Applications were extradited to other
 * hierarchies", the hierarchy's applets, its load files in an order where none goes before one that imports it ("If
 * other Executable Load Files that are part of the SD's hierarchy ... make references to this Executable Load File,
 * then delete the referencing Executable Load Files ... and the Executable Load File itself"), its RFM instances, its
 * domains from the deepest up. Refused before any write: a domain or applet of it selected elsewhere, a domain with
 * Mandated DAP, a load file imported from outside it (no "Logically Deleted with References" here), the MNO-SD or the
 * ISD-A in it.
 */
static urdos_sw delete_hierarchy(ctx *c, uint8_t root)
{
    uint32_t set = hierarchy_of(c->fs, root);
    urdos_applet_record e;
    bool file_in[URDOS_LOAD_FILES_MAX];
    urdos_load_file_record files[URDOS_LOAD_FILES_MAX];
    uint8_t i;
    unsigned pass;

    memset(file_in, 0, sizeof(file_in));
    if (c->call->platform || (set & (1u << MNO_SD)) != 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        urdos_sd sd;

        if ((set & (1u << i)) != 0u && urdos_sd_read(c->fs, i, &sd) &&
            (holds(&sd, URDOS_PRIV_MANDATED_DAP_VERIFICATION) || selected_elsewhere(c->card, false, i))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    for (i = 0u; c->pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        file_in[i] = urdos_applet_rt_load_file_at(c->pkg, i, &files[i]) && in_set(c->fs, set, files[i].sd_aid, files[i].sd_aid_len);
    }
    /* A load file of the hierarchy imported by one outside it would have to be logically deleted with references: refused. */
    for (i = 0u; c->pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (file_in[i]) {
            uint16_t importers = 0u;
            uint8_t p;

            if (!urdos_applet_rt_load_file_importers(c->card, c->pkg, i, &importers)) {
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            /* An importer that is no load file of the hierarchy (or none of the registry's places) refuses it. */
            for (p = 0u; p < URDOS_LOAD_FILES_MAX; p++) {
                if (file_in[p]) {
                    importers = (uint16_t)(importers & ~(1u << p));
                }
            }
            if (importers != 0u) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
        }
    }
    /* Every applet of the hierarchy or of its load files, refused while one is active. */
    for (i = 0u; c->owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(c->card, c->owner, i, &e) &&
            in_set(c->fs, set, e.sd_aid, e.sd_aid_len) &&
            urdos_applet_rt_applet_active(c->card, c->owner, e.instance, c->card->channel)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* ---- from here on it writes; a refusal of the runtime now is answered, what went before stays doomed ---- */
    for (pass = 0u; c->owner_known && pass <= URDOS_APPLET_INSTANCES_MAX; pass++) {
        bool any = false;

        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            bool of_files = false;
            uint8_t p;

            if (!urdos_applet_rt_applet_at(c->card, c->owner, i, &e)) {
                continue;
            }
            for (p = 0u; p < URDOS_LOAD_FILES_MAX; p++) {
                of_files = of_files || (file_in[p] && e.load_file_aid_len == files[p].aid_len && memcmp(e.load_file_aid, files[p].aid, e.load_file_aid_len) == 0);
            }
            if (of_files || in_set(c->fs, set, e.sd_aid, e.sd_aid_len)) {
                bool uninstalled = false;
                urdos_applet_delete_status st = (urdos_applet_delete_status)urdos_applet_rt_applet_delete(c->card, c->owner, &e.instance, 1u, NO_LOAD_FILE, &uninstalled);

                if (st != URDOS_APPLET_DELETE_OK || !card_reset_back(c, e.privileges)) {
                    urdos_tx_doom(urdos_card_tx(c->card));
                    return (st != URDOS_APPLET_DELETE_OK) ? delete_answer(st) : URDOS_SW_EXEC_MEMORY_PROBLEM;
                }
                any = true;
            }
        }
        if (!any) {
            break;
        }
    }
    /* The load files, one no other one left imports first: at most as many passes as files. */
    for (pass = 0u; c->pkg != NULL && pass < FILES_MAX; pass++) {
        bool any = false;

        for (i = 0u; i < URDOS_LOAD_FILES_MAX; i++) {
            bool damaged = false;
            urdos_sw sw;

            if (!file_in[i] || imported(c, i, &damaged)) {
                continue;
            }
            if (damaged) {
                urdos_tx_doom(urdos_card_tx(c->card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            sw = delete_file(c, i);
            if (sw != URDOS_SW_OK) {
                urdos_tx_doom(urdos_card_tx(c->card));
                return sw;
            }
            file_in[i] = false;
            any = true;
        }
        if (!any) {
            break;
        }
    }
    for (i = 0u; i < URDOS_LOAD_FILES_MAX; i++) {
        if (file_in[i]) {
            /* A cycle of imports inside the hierarchy cannot be: the linker refuses one. Doomed, not half kept. */
            urdos_tx_doom(urdos_card_tx(c->card));
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* The RFM instances of its domains. */
    for (i = 0u; i < URDOS_RFM_MAX; i++) {
        urdos_rfm rfm;

        if (urdos_rfm_read(c->fs, i, &rfm) && rfm.sd < URDOS_SD_MAX && (set & (1u << rfm.sd)) != 0u && urdos_rfm_remove(c->fs, i) != URDOS_FS_OK) {
            urdos_tx_doom(urdos_card_tx(c->card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* Its domains, a leaf first: at most as many passes as domains. */
    for (pass = 0u; set != 0u && pass < URDOS_SD_MAX; pass++) {
        for (i = 0u; i < URDOS_SD_MAX; i++) {
            urdos_sd sd;
            uint8_t k;
            bool leaf = true;

            if ((set & (1u << i)) == 0u) {
                continue;
            }
            for (k = 0u; k < URDOS_SD_MAX; k++) {
                urdos_sd below;

                if (k != i && (set & (1u << k)) != 0u && urdos_sd_read(c->fs, k, &below) && below.associated == i) {
                    leaf = false;
                }
            }
            if (!leaf) {
                continue;
            }
            if (!urdos_sd_read(c->fs, i, &sd) || urdos_sd_remove(c->fs, i) != URDOS_FS_OK || !card_reset_back(c, sd.privileges)) {
                urdos_tx_doom(urdos_card_tx(c->card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            set &= ~(1u << i);
        }
    }
    return URDOS_SW_OK;
}

#if URDOS_HAS_ELF_UPGRADE
/*
 * GP Amendment H v1.1 clause 3.2.1 (page 11), "It shall not be possible to delete a Security
 * Domain that is associated with any of the ELFs and/or Application instances involved in the ELF Upgrade Process ...
 * Other unrelated Security Domains may still be deleted": each domain of `set` (the one named, a hierarchy, the domain
 * itself on Self-Removal) asked of the session (core/src/elf_upgrade.c urdos_elf_involved_domain).
 */
static bool upgrade_domain_in(ctx *c, uint32_t set)
{
    uint8_t i;

    for (i = 0u; c->owner_known && i < URDOS_SD_MAX; i++) {
        urdos_sd sd;

        if ((set & (1u << i)) != 0u && urdos_sd_read(c->fs, i, &sd) && urdos_elf_involved_domain(c->card, c->owner, sd.aid, sd.aid_len)) {
            return true;
        }
    }
    return false;
}
#endif

/* ---- DELETE ---- */

/* ---- the Delete Token and the Delete Receipt ---- */

typedef struct {
    bool delegated; /* the domain has Delegated Management: a receipt follows */
    bool any;
    uint8_t generator;
    const uint8_t *token_id;
    size_t token_id_len;
} delete_delegation;

/*
 * CIC v2.1 clause 5.3.2.3.1 (page 41): 'B6' and '9E' at a domain without Delegated Management "rejected with a response
 * of '6A88' or '6A80'" ('6A80' here); with it "The presence in the command data field of tag '9E' ... is mandatory" and
 * the token "shall be verified by the closest Security Domain with Token Verification privilege up in the hierarchy ...
 * If this verification fails, then a response of '6982'". GPCS v2.4 clause 9.1.3.2: Authorized Management with an
 * off-card entity that is not the provider takes a token too. Table C-9: P1, P2, the length of what is before
 * '9E', then that. What a receipt needs is looked at before anything is deleted (section C.1.1.2).
 */
static urdos_sw delete_token(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, const ctx *c, const delete_data *x,
                             delete_delegation *d)
{
    bool needs = urdos_token_needed(&c->me, call->key_domain == call->domain);
    urdos_sw sw;

    (void)card;
    memset(d, 0, sizeof(*d));
    if (!needs) {
        return x->delegated ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
    }
    /* Delegated Management: '9E' "is mandatory" (a malformed command, '6A80'); Authorized Management on another domain's keys: no token, '6982'. */
    if (x->token == NULL || x->token_len == 0u) {
        return holds(&c->me, URDOS_PRIV_DELEGATED_MANAGEMENT) ? URDOS_SW_INCORRECT_DATA : URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (x->crt != NULL) {
        (void)urdos_token_id_of(x->crt, x->crt_len, &d->token_id, &d->token_id_len);
    }
    sw = urdos_token_verify(c->fs, call->domain, cmd->p1, cmd->p2, cmd->data, x->token_at, x->token, x->token_len, d->token_id, d->token_id_len, 0u);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (holds(&c->me, URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        sw = urdos_receipt_ready(c->fs, call->domain, &d->any, &d->generator);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        d->delegated = true;
    }
    return URDOS_SW_OK;
}

/* The Delete Confirmation (clause 11.2.3.1, Table 11-13) with the Delete Receipt of Table C-15: the deleted AID with its length. */
static urdos_sw delete_confirmation(urdos_card *card, const urdos_sd_call *call, const delete_data *x, const delete_delegation *d, urdos_response *resp)
{
    uint8_t data[1u + AID_MAX];
    size_t out_len = 0u;
    urdos_sw sw;

    data[0] = x->aid_len;
    memcpy(&data[1], x->aid, x->aid_len);
    sw = urdos_receipt_confirm(urdos_domain_fs(card, call->platform), d->any, d->generator, data, 1u + x->aid_len, d->token_id, d->token_id_len,
                               resp->buf, call->response_room, &out_len);
    if (sw != URDOS_SW_OK) {
        urdos_tx_doom(urdos_card_tx(card));
        resp->len = 0u;
        return sw;
    }
    resp->len = (uint16_t)out_len;
    return URDOS_SW_OK;
}

static urdos_sw delete_whole(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    delete_data x;
    ctx c;
    delete_delegation d;
    urdos_sw sw;

    memset(&d, 0, sizeof(d));
    /* GPCS v2.4 Table 11-2 (page 157): AUTHENTICATED; GPCS v2.4 clause 9.5.5: "Check that the current Security Level is AUTHENTICATED". */
    if (!urdos_sd_authenticated(call)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* Clause 5.3.2.2: '00' and '80'; '40' with Cumulative Delete (built); '20' Self-Removal (GPCS v2.4 clause 9.5.5, built); else '6A86'. */
    if (cmd->p2 != P2_OBJECT && cmd->p2 != P2_AND_RELATED && cmd->p2 != P2_HIERARCHY && cmd->p2 != P2_SELF_REMOVAL) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Clause 5.3.2.3.1: "If the data field is not formatted correctly, a response of '6A80'". */
    if (!data_read(cmd->data, cmd->data_len, &x)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 11.2.3: "A data field shall always be returned in the response message", here the single '00'. */
    if (call->response_room < 1u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memset(&c, 0, sizeof(c));
    c.card = card;
    c.call = call;
    c.fs = urdos_domain_fs(card, call->platform);
    if (c.fs == NULL || !urdos_sd_read(c.fs, call->domain, &c.me)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!x.aid_given) {
        /* DELETE [key] of the receiving domain's own key sets (Table 11-24 with P2 '00', or '80' as pySim sends it). */
        if (cmd->p2 != P2_OBJECT && cmd->p2 != P2_AND_RELATED) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        sw = delete_keys(card, c.fs, call->domain, &x);
    } else {
        uint8_t index = 0u;
        urdos_applet_record a;
        uint8_t i;
        bool found = false;

        c.owner_known = urdos_sd_load_owner(card, call->platform, &c.owner);
        c.pkg = c.owner_known ? urdos_applet_rt_area(card, c.owner, URDOS_AREA_PACKAGE) : NULL;
        /* GPCS v2.4 clause 9.5.4 and 9.5.5 need the domain's own privilege; the others Authorized Management (clause 9.5.1). */
        if (cmd->p2 == P2_SELF_REMOVAL) {
            /*
             * Clause 11.2.2.3.1: "the AID of the Security Domain that received the command shall be provided"; clause
             * 9.5.5: "Check that the requesting on-card entity is a Security Domain with the Self-Removal privilege"; the
             * MNO-SD is its profile's root and the ISD-A the platform's: neither removes itself here.
             */
            if (!(x.aid_len == c.me.aid_len && memcmp(x.aid, c.me.aid, x.aid_len) == 0) || x.delegated) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (!holds(&c.me, URDOS_PRIV_SELF_REMOVAL) || call->platform || call->domain == MNO_SD) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
#if URDOS_HAS_ELF_UPGRADE
            /* Amd H v1.1 page 11: a domain of an ELF Upgrade Session does not remove itself either ('6985'). */
            if (upgrade_domain_in(&c, hierarchy_of(c.fs, call->domain))) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
#endif
            sw = delete_hierarchy(&c, call->domain);
            if (sw == URDOS_SW_OK && call->transport == URDOS_SD_BY_SCP03 && card->sel.application == (uint8_t)URDOS_APPLICATION_SD &&
                card->sel.domain == call->domain && !card->sel.domain_platform) {
                /*
                 * "Deselect the SD (note that this has the effect of closing the secure channel). The logical channel
                 * remains open with no currently selected Application." The session's slot stays until the response is
                 * protected with it; no command reaches a domain on the channel before the next SELECT, which ends it.
                 */
                card->sel.application = (uint8_t)URDOS_APPLICATION_NONE;
            }
        } else {
            /* Clause 9.5.1: "the requesting on-card entity is a Security Domain with Delegated Management or Authorized Management privilege". */
            if (((call->platform || call->domain != MNO_SD) && c.me.life_cycle != URDOS_SD_PERSONALIZED) ||
                (!holds(&c.me, URDOS_PRIV_AUTHORIZED_MANAGEMENT) && !holds(&c.me, URDOS_PRIV_DELEGATED_MANAGEMENT))) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            sw = delete_token(card, call, cmd, &c, &x, &d);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            if (domain_of(c.fs, x.aid, x.aid_len, &index)) {
                urdos_sd sd;

                (void)urdos_sd_read(c.fs, index, &sd);
#if URDOS_HAS_ELF_UPGRADE
                /* Amd H v1.1 page 11, the domain (or a domain of the hierarchy) of an ELF Upgrade Session: '6985'. */
                if (cmd->p2 != P2_AND_RELATED && upgrade_domain_in(&c, (cmd->p2 == P2_HIERARCHY) ? hierarchy_of(c.fs, index) : (1u << index))) {
                    return URDOS_SW_CONDITIONS_NOT_SATISFIED;
                }
#endif
                if (cmd->p2 == P2_HIERARCHY) {
                    /* Clause 9.5.4: "Check that the requesting on-card entity is a Security Domain with the Global Delete privilege". */
                    if (!holds(&c.me, URDOS_PRIV_GLOBAL_DELETE) || index == call->domain || urdos_sd_is_ancestor(c.fs, index, call->domain)) {
                        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
                    }
                    sw = delete_hierarchy(&c, index);
                } else if (cmd->p2 == P2_AND_RELATED) {
                    /* "only the AID of the Executable Load File shall be provided in the data field". */
                    return URDOS_SW_INCORRECT_DATA;
                } else {
                    sw = delete_domain(&c, index, &sd);
                }
                found = true;
            }
            if (!found && cmd->p2 == P2_HIERARCHY) {
                /* "Check that the AID to be deleted refers to a Security Domain." */
                return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
            }
            /*
             * The resident ARA's load file is the card's, referenced by the OS ARA-M on every card (CIC v2.1 page
             * 41: "If the Application or Executable Load File is still being referenced on the card ... '6985'").
             */
            if (!found && urdos_ara_is_load_file(x.aid, x.aid_len)) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            if (!found) {
                urdos_ara_env env = urdos_ara_card_env(card);
                urdos_fs *own = call->platform ? env.platform : env.fs;
                uint8_t place = 0u;

                if (own != NULL && urdos_ara_find(own, x.aid, x.aid_len, &place)) {
                    /* P2 '80': "only the AID of the Executable Load File shall be provided", as for an applet. */
                    sw = (cmd->p2 == P2_AND_RELATED) ? URDOS_SW_INCORRECT_DATA
                                                     : delete_ara(&c, &env, (uint8_t)(call->platform ? (URDOS_ARA_ON_PLATFORM | place) : place));
                    found = true;
                }
            }
            /*
             * GP Amendment H v1.1 clause 3.4 (page 20), "shall always be rejected during an ELF Upgrade Session":
             * DELETE of an instance of the old or new ELF versions, of the old or new ELF versions.
             */
            if (!found && c.owner_known &&
                (urdos_elf_involved_load_file(card, c.owner, x.aid, x.aid_len) || urdos_elf_involved_instance(card, c.owner, x.aid, x.aid_len))) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            for (i = 0u; !found && c.pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
                urdos_load_file_record f;

                if (urdos_applet_rt_load_file_at(c.pkg, i, &f) && f.aid_len == x.aid_len && memcmp(f.aid, x.aid, x.aid_len) == 0) {
                    sw = delete_load_file(&c, i, &f, cmd->p2 == P2_AND_RELATED);
                    found = true;
                }
            }
            for (i = 0u; !found && c.owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
                if (urdos_applet_rt_applet_at(card, c.owner, i, &a) && a.aid_len == x.aid_len && memcmp(a.aid, x.aid, x.aid_len) == 0) {
                    sw = (cmd->p2 == P2_AND_RELATED) ? URDOS_SW_INCORRECT_DATA : delete_applet(&c, &a);
                    found = true;
                }
            }
            /* CIC v2.1 page 41: "If the AID is not present as an Application or Executable Load File in the GlobalPlatform Registry, '6A88'". */
            if (!found) {
                return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
            }
        }
    }
    if (sw == URDOS_SW_OK && d.delegated) {
        return delete_confirmation(card, call, &x, &d, resp);
    }
    if (sw == URDOS_SW_OK) {
        /* Clause 11.2.3.1: '00' for DELETE [key]; for [card content] the confirmation's length, '00' without Delegated Management. */
        resp->buf[0] = 0x00u;
        resp->len = 1u;
    }
    return sw;
}

/*
 * DELETE (GPCS v2.4 clause 11.2; CIC v2.1 clause 5.3). P1 is '00' or, with
 * chaining (Table 11-21, CIC v2.1 clause 5.3.2.1), '80'; b7 to b1 are RFU: '6A86' on any
 * part. The parts put together by core/src/sd_chain.c, the whole command processed once.
 */
urdos_sw urdos_sd_delete(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_command whole;
    urdos_sw sw;

    resp->len = 0u;
    if ((cmd->p1 & (uint8_t)~URDOS_SD_CHAIN_MORE) != 0x00u) {
        urdos_sd_chain_done(card);
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (urdos_sd_chain_take(card, call, cmd, &whole, &sw)) {
        return sw;
    }
    sw = delete_whole(card, call, &whole, resp);
    urdos_sd_chain_done(card);
    return sw;
}

/*
 * The Deletion Sequence of an ELF upgrade and the deletions of its Recovery Procedure and [abort] (GP
 * Amendment H v1.1 clauses 3.2.2, 3.2.4.2): the load file `aid` of `owner` and every instance of it, inside the open
 * transaction, the session having checked the domains when it started; with `quiet` no instance's uninstall (the OPEN
 * invokes none). '6A88' when the load file is not there.
 */
urdos_sw urdos_sd_delete_for_upgrade(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, bool quiet)
{
    urdos_applet_record scratch;
    uint16_t instances[URDOS_APPLET_DELETE_INSTANCES_MAX];
    urdos_load_file_record f;
    ctx c;
    int n;
    uint8_t place;

    memset(&c, 0, sizeof(c));
    c.card = card;
    c.owner_known = true;
    c.owner = owner;
    c.pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    for (place = 0u; c.pkg != NULL && place < URDOS_LOAD_FILES_MAX; place++) {
        if (urdos_applet_rt_load_file_at(c.pkg, place, &f) && f.aid_len == aid_len && memcmp(f.aid, aid, aid_len) == 0) {
            break;
        }
    }
    if (c.pkg == NULL || place >= URDOS_LOAD_FILES_MAX) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    n = instances_of(&c, f.aid, f.aid_len, &scratch, instances, URDOS_APPLET_DELETE_INSTANCES_MAX);
    if (n < 0) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (n == 0) {
        return delete_file(&c, place);
    }
    {
        bool uninstalled = false;
        urdos_applet_delete_status st =
            (urdos_applet_delete_status)(quiet ? urdos_applet_rt_applet_delete_quiet(card, owner, instances, (uint8_t)n, place, &uninstalled)
                                           : urdos_applet_rt_applet_delete(card, owner, instances, (uint8_t)n, place, &uninstalled));

        if (st != URDOS_APPLET_DELETE_OK && uninstalled) {
            urdos_tx_doom(urdos_card_has_files(card) ? urdos_card_tx(card) : &card->platform->tx);
        }
        return delete_answer(st);
    }
}
