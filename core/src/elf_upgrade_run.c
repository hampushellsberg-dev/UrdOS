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
 * UrdOS: the phases of an ELF Upgrade Session on the applet runtime (GP Amendment H v1.1 clauses 3.2.2 to 3.2.4,
 * pages 12 to 18). Each sequence goes instance by instance; before an instance's method is invoked the record is
 * written with the sequence's INTERRUPTED status of Table 4-8 and the instance reached, and the command's transaction
 * is committed up to there (urdos_elf_commit_step), so a power cut leaves the session where page 14 and page 17 say
 * it resumes: "restart, invoking onSave() methods starting from that Application instance", "from the last one that
 * could not return". The Deletion Sequence is one step: the deletion of the old ELF versions and their instances is
 * committed with the record of the Loading Phase, so it is whole or not begun ("atomic and irreversible").
 *
 * A492, A493: the saved instance data. onSave() returns a root Element (the runtime's Upgrade API), kept in the
 * record and held by the runtime (urdos_elf_saved_root) for as long as the session keeps it. At the end of the
 * Cleanup Sequence the mapped objects are reset (page 37) and everything the roots reach is looked at for a custom
 * object ('6410', page 12); the Deletion Sequence parks the saved objects of the old contexts with the runtime
 * (urdos/applet_rt.h urdos_applet_rt_saved), so that the special deletion of page 13 keeps them; the Restore
 * Sequence gives those a root reaches to the new instance before its onRestore(root) (page 17); a Recovery Procedure
 * or [abort] parks them again before the new instances go. The collector runs where pages 14 and 17 ask for it.
 */
#include <string.h>

#include "elf_upgrade_internal.h"
#include "sd_load.h"
#include "urdos/applet_rt.h"
#include "urdos/tx.h"
#include "urdos/wipe.h"

#if URDOS_HAS_ELF_UPGRADE

/* ---- what the Upgrade API's natives ask while an instance is installed or restored ---- */

static struct {
    bool on;
    uint8_t phase;     /* URDOS_ELF_PHASE_* */
    uint16_t instance; /* the instance whose method runs; 0 for the one install() makes */
    uint8_t major;
    uint8_t minor;
    uint8_t aid_len;
    uint8_t aid[URDOS_ELF_AID_MAX];
} upgrading;

static void upgrading_set(const urdos_elf_request *q, uint8_t phase, uint16_t instance)
{
    upgrading.on = true;
    upgrading.phase = phase;
    upgrading.instance = instance;
    upgrading.major = q->old_major;
    upgrading.minor = q->old_minor;
    upgrading.aid_len = q->old_aid_len;
    memcpy(upgrading.aid, q->old_aid, q->old_aid_len);
}

uint8_t urdos_elf_upgrade_phase(uint16_t *instance)
{
    *instance = upgrading.instance;
    return upgrading.on ? upgrading.phase : (uint8_t)URDOS_ELF_PHASE_NONE;
}

static void upgrading_end(void)
{
    memset(&upgrading, 0, sizeof(upgrading));
}

bool urdos_elf_upgrade_context(uint8_t *major, uint8_t *minor, const uint8_t **aid, uint8_t *aid_len)
{
    if (!upgrading.on) {
        return false;
    }
    *major = upgrading.major;
    *minor = upgrading.minor;
    *aid = upgrading.aid;
    *aid_len = upgrading.aid_len;
    return true;
}

/* ---- helpers ---- */

static bool same_aid(const uint8_t *a, uint8_t a_len, const uint8_t *b, uint8_t b_len)
{
    return a_len == b_len && a_len != 0u && memcmp(a, b, a_len) == 0;
}

/* The instance of `owner` named `aid`; false for none. */
static bool instance_named(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, urdos_applet_record *e)
{
    uint8_t i;

    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(card, owner, i, e) && same_aid(e->aid, e->aid_len, aid, aid_len)) {
            return true;
        }
    }
    return false;
}

/* The ELF a request expects: the new version, or the old one after the Recovery Procedure began (page 18). */
static void expected(const urdos_elf_record *rec, uint8_t r, const uint8_t **aid, uint8_t *aid_len)
{
    if ((rec->flags & URDOS_ELF_RECORD_RECOVERY) != 0u) {
        *aid = rec->request[r].old_aid;
        *aid_len = rec->request[r].old_aid_len;
    } else {
        *aid = rec->request[r].new_aid;
        *aid_len = rec->request[r].new_aid_len;
    }
}

/*
 * The record gone: NO_UPGRADE_SESSION (pages 14, 15, 18: "All session data shall be deleted"); `sw` is
 * answered. Then the collector of the owner's heap (page 14: the collector of the heap is invoked for
 * every Application instance), which no longer keeps the saved roots: what only they reached goes.
 */
static urdos_sw ended(urdos_card *card, urdos_elf_record *rec, urdos_sw sw)
{
    uint16_t owner = rec->owner;

    memset(rec, 0, sizeof(*rec));
    if (!urdos_elf_record_write(card, rec)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    (void)urdos_applet_rt_saved(card, owner, URDOS_APPLET_SAVED_COLLECT, NULL, 0u, NULL, 0u, 0u, 0u);
    return sw;
}

/* The session's root Elements (the saved instances' that are not null). */
static uint8_t roots_of(const urdos_elf_record *rec, uint16_t *roots)
{
    uint8_t n = 0u;
    uint8_t i;

    for (i = 0u; i < rec->saved_count; i++) {
        if (rec->saved[i].root != 0u) {
            roots[n++] = rec->saved[i].root;
        }
    }
    return n;
}

static urdos_sw step(urdos_card *card, urdos_elf_record *rec, uint8_t status, uint8_t which, uint8_t index)
{
    rec->status = status;
    rec->step = which;
    rec->index = index;
    return urdos_elf_commit_step(card, rec) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* The load file ids of the requests' old versions (for the custom-object check); false when one is gone. */
static bool old_ids(urdos_card *card, const urdos_elf_record *rec, uint16_t *ids)
{
    urdos_load_file_record e;
    uint8_t r;

    for (r = 0u; r < rec->requests; r++) {
        if (!urdos_elf_load_file(card, rec->owner, rec->request[r].old_aid, rec->request[r].old_aid_len, &e)) {
            return false;
        }
        ids[r] = e.id;
    }
    return true;
}

/* ---- the Saving Phase (clause 3.2.2) ---- */

#define SAVED_CUSTOM 0x04u  /* its root is a custom object (page 12) */
#define SAVED_OTHER 0x08u   /* its root is an object this card cannot keep through the deletion */

static urdos_sw data_saving(urdos_card *card, urdos_elf_record *rec)
{
    uint16_t ids[URDOS_ELF_REQUESTS_MAX];
    urdos_applet_record e;
    uint8_t i;
    urdos_sw sw;

    if (!old_ids(card, rec, ids)) {
        return ended(card, rec, (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED);
    }
    /*
     * Page 14: the OPEN invokes the heap's collector for the last Application instance whose onSave()
     * method was invoked and could not return: the Elements a cut onSave() made and nobody keeps go before
     * it runs again (the roots of the instances before it are the runtime's, urdos_elf_saved_root). A
     * collector that cannot run leaves them to the next one: onSave() makes new ones (page 33).
     */
    (void)urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_COLLECT, NULL, 0u, NULL, 0u, 0u, 0u);
    for (i = rec->index; i < rec->saved_count; i++) {
        urdos_elf_saved *s = &rec->saved[i];
        uint16_t root = 0u;
        uint16_t package = 0u;
        uint8_t got;
        uint8_t r;

        /* Page 12: "in the same order the Application instances were initially installed (i.e. historical order)". */
        sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_SAVING, (uint8_t)URDOS_ELF_STEP_SAVING, i);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (!instance_named(card, rec->owner, s->aid, s->aid_len, &e)) {
            return ended(card, rec, (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED);
        }
        upgrading_set(&rec->request[s->request], (uint8_t)URDOS_ELF_PHASE_SAVING, e.instance);
        got = urdos_applet_rt_upgrade_event(card, rec->owner, e.instance, URDOS_APPLET_UPGRADE_SAVE, 0u, &root, &package);
        upgrading_end();
        /* Page 13: "If the onSave() method throws an exception, the Data Saving Sequence and the entire ELF Upgrade Process shall be aborted". */
        if (got == URDOS_APPLET_UPGRADE_THREW || got == URDOS_APPLET_UPGRADE_FAULT) {
            return ended(card, rec, (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED);
        }
        s->root = root;
        s->flags = (uint8_t)(s->flags & (uint8_t)~(SAVED_CUSTOM | SAVED_OTHER));
        /* An Element of UpgradeManager.createElement is no flag; the custom objects it reaches are looked for below. */
        if (root != 0u && package != (uint16_t)(URDOS_APPLET_UPGRADE_LIBRARY)) {
            uint8_t flag = SAVED_OTHER;

            for (r = 0u; r < rec->requests; r++) {
                if (package == ids[r]) {
                    flag = SAVED_CUSTOM;
                }
            }
            s->flags = (uint8_t)(s->flags | flag);
        }
        s->flags = (uint8_t)(s->flags | URDOS_ELF_SAVED_DONE);
    }
    return step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_CLEANUP, (uint8_t)URDOS_ELF_STEP_CLEANUP, 0u);
}

static urdos_sw cleanup(urdos_card *card, urdos_elf_record *rec)
{
    urdos_applet_record e;
    uint8_t i;
    urdos_sw sw;

    for (i = rec->index; i < rec->saved_count; i++) {
        sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_CLEANUP, (uint8_t)URDOS_ELF_STEP_CLEANUP, i);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        /* Page 13: "Any exception thrown by this method shall be caught and ignored". */
        if (instance_named(card, rec->owner, rec->saved[i].aid, rec->saved[i].aid_len, &e)) {
            upgrading_set(&rec->request[rec->saved[i].request], (uint8_t)URDOS_ELF_PHASE_SAVING, e.instance);
            (void)urdos_applet_rt_upgrade_event(card, rec->owner, e.instance, URDOS_APPLET_UPGRADE_CLEANUP, 0u, NULL, NULL);
            upgrading_end();
        }
    }
    /*
     * Page 37: "All mapped object references (stored with setMappedObject()) are reset at the end of the Saving Phase";
     * no applet code runs after the last onCleanup(), so here, before the custom objects are looked for: a mapped
     * object names the custom object an Element stands for, and is no saved one. Then everything the roots reach.
     */
    {
        uint16_t roots[URDOS_ELF_SAVED_MAX];
        uint16_t ids[URDOS_ELF_REQUESTS_MAX];
        uint8_t n = roots_of(rec, roots);
        uint8_t got;

        if (n != 0u) {
            if (!old_ids(card, rec, ids) ||
                urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_MAPPED_RESET, roots, n, NULL, 0u, 0u, 0u) != URDOS_APPLET_SAVED_OK) {
                urdos_tx_doom(urdos_elf_tx(card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            got = urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_CUSTOM, roots, n, ids, rec->requests, 0u, 0u);
            if (got == URDOS_APPLET_SAVED_CUSTOM_FOUND) {
                return ended(card, rec, (urdos_sw)URDOS_ELF_SW_CUSTOM_OBJECTS);
            }
            if (got != URDOS_APPLET_SAVED_OK) {
                urdos_tx_doom(urdos_elf_tx(card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
    }
    /* Page 12: custom objects saved "shall be detected by the end of the Cleanup Sequence, and shall result in the automatic abortion". */
    for (i = 0u; i < rec->saved_count; i++) {
        if ((rec->saved[i].flags & SAVED_CUSTOM) != 0u) {
            return ended(card, rec, (urdos_sw)URDOS_ELF_SW_CUSTOM_OBJECTS);
        }
    }
    for (i = 0u; i < rec->saved_count; i++) {
        if ((rec->saved[i].flags & SAVED_OTHER) != 0u) {
            return ended(card, rec, (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED);
        }
    }
    return step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_DELETE, (uint8_t)URDOS_ELF_STEP_DELETE, 0u);
}

/*
 * Page 13: "The OPEN shall check that the ELF(s) and all its (their) Application instances can be deleted together. If
 * the deletion is rejected, then the Saving Phase shall be aborted." The deletion of each old version; one that a later
 * one imports waits for it (a library of the same session, page 26), so the requests are gone through until none is left
 * or a pass deletes none.
 */
static urdos_sw deletion(urdos_card *card, urdos_elf_record *rec)
{
    bool gone[URDOS_ELF_REQUESTS_MAX];
    uint8_t left = rec->requests;
    uint8_t pass;
    uint8_t r;

    memset(gone, 0, sizeof(gone));
    /*
     * Page 13: "Only custom objects (including the Application instance itself) and non-custom objects that
     * were not saved using the Upgrade API shall be deleted": the saved ones of the old contexts parked with
     * the runtime first, in this deletion's transaction, so that the deletion of their contexts leaves them.
     */
    {
        uint16_t roots[URDOS_ELF_SAVED_MAX];
        uint16_t ids[URDOS_ELF_REQUESTS_MAX];
        uint8_t n = roots_of(rec, roots);

        if (n != 0u && (!old_ids(card, rec, ids) ||
                        urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_PARK, roots, n, ids, rec->requests, 0u, 0u) != URDOS_APPLET_SAVED_OK)) {
            urdos_tx_doom(urdos_elf_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    for (pass = 0u; pass < rec->requests && left != 0u; pass++) {
        for (r = 0u; r < rec->requests; r++) {
            urdos_sw sw;

            if (gone[r]) {
                continue;
            }
            sw = urdos_sd_delete_for_upgrade(card, rec->owner, rec->request[r].old_aid, rec->request[r].old_aid_len, true);
            if (sw == URDOS_SW_OK) {
                gone[r] = true;
                left--;
            } else if (sw != URDOS_SW_CONDITIONS_NOT_SATISFIED) {
                /* The store or the runtime refused: nothing of this command's deletion stands (core/src/card.c). */
                urdos_tx_doom(urdos_elf_tx(card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
    }
    if (left != 0u) {
        /*
         * Refused before anything of the refused one was written (a dependency, an instance active): what was
         * deleted in this pass goes with the command's undoing, and the session ends in a command of its own.
         */
        urdos_tx_doom(urdos_elf_tx(card));
        return (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED;
    }
    /* "After the Saving Phase is completed, the process enters the Loading Phase", committed with the deletion. */
    urdos_elf_loading_status(card, rec);
    return urdos_elf_commit_step(card, rec) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_elf_run_saving(urdos_card *card, urdos_elf_record *rec)
{
    urdos_sw sw = URDOS_SW_OK;

    /* Page 14 on [resume]: each sequence from the instance it reached. */
    if (rec->step == (uint8_t)URDOS_ELF_STEP_SAVING) {
        sw = data_saving(card, rec);
    }
    if (sw == URDOS_SW_OK && rec->step == (uint8_t)URDOS_ELF_STEP_CLEANUP) {
        sw = cleanup(card, rec);
    }
    if (sw == URDOS_SW_OK && rec->step == (uint8_t)URDOS_ELF_STEP_DELETE) {
        sw = deletion(card, rec);
    }
    return sw;
}

/* ---- the Restore Phase (clause 3.2.4) ---- */

/* Clause 3.2.4.1 for each expected ELF: its domain the old one's, at least the old one's module AIDs. */
static urdos_sw conforming(urdos_card *card, const urdos_elf_record *rec)
{
    urdos_area *pkg = urdos_applet_rt_area(card, rec->owner, URDOS_AREA_PACKAGE);
    urdos_load_file_record e;
    uint8_t r;

    for (r = 0u; r < rec->requests; r++) {
        const urdos_elf_request *q = &rec->request[r];
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;
        uint8_t m;

        expected(rec, r, &aid, &aid_len);
        if (pkg == NULL || !urdos_elf_load_file(card, rec->owner, aid, aid_len, &e)) {
            return (urdos_sw)URDOS_ELF_SW_WARN_UNKNOWN_RECOVERY;
        }
        if (!same_aid(e.sd_aid, e.sd_aid_len, q->sd_aid, q->sd_aid_len)) {
            return (urdos_sw)URDOS_ELF_SW_WARN_DOMAIN_RECOVERY;
        }
        for (m = 0u; m < q->modules; m++) {
            uint8_t k;
            bool has = false;

            for (k = 0u; k < e.modules && !has; k++) {
                uint8_t mod[URDOS_APPLET_AID_MAX];
                uint8_t mod_len = 0u;

                has = urdos_applet_rt_load_file_module(pkg, &e, k, mod, &mod_len) && same_aid(mod, mod_len, q->module[m], q->module_len[m]);
            }
            if (!has) {
                return (urdos_sw)URDOS_ELF_SW_WARN_MODULES_RECOVERY;
            }
        }
    }
    return URDOS_SW_OK;
}

/* One instance of the Installation Sequence (page 16). */
static bool install_one(urdos_card *card, const urdos_elf_record *rec, const urdos_elf_saved *s)
{
    const urdos_elf_request *q = &rec->request[s->request];
    urdos_applet_install_request in;
    urdos_applet_record e;
    const uint8_t *aid = NULL;
    uint8_t aid_len = 0u;
    urdos_applet_install_result got;

    expected(rec, s->request, &aid, &aid_len);
    memset(&in, 0, sizeof(in));
    in.owner = rec->owner;
    in.load_file_aid = aid;
    in.load_file_aid_len = aid_len;
    in.module_aid = s->module;
    in.module_aid_len = s->module_len;
    in.instance_aid = s->aid;
    in.instance_aid_len = s->aid_len;
    /* "Assign the Application instance the same privileges as before", "Associate ... to the same Security Domain". */
    in.privileges = s->privileges;
    in.sd_aid = s->sd_aid;
    in.sd_aid_len = s->sd_aid_len;
    in.selectable = (s->life_cycle & URDOS_APPLET_SELECTABLE) == URDOS_APPLET_SELECTABLE;
    in.implicit = s->implicit;
    in.implicit_count = s->implicit_count;
    in.quota = s->quota;
    in.volatile_quota = s->volatile_quota;
    in.system_params = (s->system_len != 0u) ? s->system : NULL;
    in.system_params_len = s->system_len;
    in.provider = (s->provider_len != 0u) ? s->provider : NULL;
    in.provider_len = s->provider_len;
    in.upgrade = true;
    upgrading_set(q, (uint8_t)URDOS_ELF_PHASE_RESTORE, 0u);
    got = urdos_applet_rt_install(card, &in);
    upgrading_end();
    if (got != URDOS_APPLET_INSTALL_OK || !instance_named(card, rec->owner, s->aid, s->aid_len, &e)) {
        return false;
    }
    /* "Restore the Registry Data of the Application instance": its life cycle as it was (an application's own states too). */
    e.life_cycle = s->life_cycle;
    return urdos_applet_rt_applet_write(card, &e);
}

/* The Recovery Procedure's or [abort]'s deletion of what the Restore Phase made: every expected ELF there and its instances. */
static urdos_sw delete_expected(urdos_card *card, urdos_elf_record *rec)
{
    uint16_t roots[URDOS_ELF_SAVED_MAX];
    uint16_t ids[URDOS_ELF_REQUESTS_MAX];
    uint8_t n = roots_of(rec, roots);
    uint8_t k = 0u;
    uint8_t r;

    /*
     * The saved objects given to the new instances parked again, their mapped objects reset first (those name the new
     * instances' custom objects), so that the deletion of the new versions leaves the saved instance data for the
     * Recovery Procedure's Restore Phase (clause 3.2.4.2); [abort] then ends the session, and the collector takes them.
     */
    for (r = 0u; r < rec->requests; r++) {
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;
        urdos_load_file_record le;

        expected(rec, r, &aid, &aid_len);
        if (urdos_elf_load_file(card, rec->owner, aid, aid_len, &le)) {
            ids[k++] = le.id;
        }
    }
    if (n != 0u && k != 0u &&
        (urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_MAPPED_RESET, roots, n, NULL, 0u, 0u, 0u) != URDOS_APPLET_SAVED_OK ||
         urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_PARK, roots, n, ids, k, 0u, 0u) != URDOS_APPLET_SAVED_OK)) {
        urdos_tx_doom(urdos_elf_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }

    for (r = 0u; r < rec->requests; r++) {
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;
        urdos_sw sw;

        expected(rec, r, &aid, &aid_len);
        sw = urdos_sd_delete_for_upgrade(card, rec->owner, aid, aid_len, true);
        if (sw != URDOS_SW_OK && sw != URDOS_SW_REFERENCED_DATA_NOT_FOUND) {
            urdos_tx_doom(urdos_elf_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        rec->request[r].loaded = false;
    }
    for (r = 0u; r < rec->saved_count; r++) {
        rec->saved[r].flags = (uint8_t)(rec->saved[r].flags & (uint8_t)~URDOS_ELF_SAVED_INSTALLED);
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_elf_run_recovery(urdos_card *card, urdos_elf_record *rec)
{
    urdos_sw sw = delete_expected(card, rec);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* Clause 3.2.4.2: "go back to the Loading Phase with a special session status of WAITING_RESTORE_FAILED". */
    rec->flags = (uint8_t)(rec->flags | URDOS_ELF_RECORD_RECOVERY);
    rec->status = (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED;
    rec->step = (uint8_t)URDOS_ELF_STEP_LOADING;
    rec->index = 0u;
    return urdos_elf_commit_step(card, rec) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/*
 * A failure of the Restore Phase (`warning`, a '62xx' of Table 4-10): the Recovery Procedure the first time; "if the
 * Restore Phase launched as part of the recovery procedure ... also fails, then the ELF Upgrade Session shall be fully
 * aborted" (page 18): then the word of the same failure with "Upgrade process aborted".
 */
static urdos_sw failed(urdos_card *card, urdos_elf_record *rec, urdos_sw warning)
{
    urdos_sw sw;

    if ((rec->flags & URDOS_ELF_RECORD_RECOVERY) == 0u) {
        sw = urdos_elf_run_recovery(card, rec);
        return (sw == URDOS_SW_OK) ? warning : sw;
    }
    sw = delete_expected(card, rec);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    switch (warning) {
    case (urdos_sw)URDOS_ELF_SW_WARN_DOMAIN_RECOVERY:
        return ended(card, rec, (urdos_sw)URDOS_ELF_SW_WRONG_DOMAIN);
    case (urdos_sw)URDOS_ELF_SW_WARN_MODULES_RECOVERY:
        return ended(card, rec, (urdos_sw)URDOS_ELF_SW_MISSING_MODULES);
    default:
        return ended(card, rec, (urdos_sw)URDOS_ELF_SW_UNKNOWN_ABORTED);
    }
}

urdos_sw urdos_elf_run_restore(urdos_card *card, urdos_elf_record *rec)
{
    urdos_applet_record e;
    urdos_sw sw;
    uint8_t i;

    if (rec->step <= (uint8_t)URDOS_ELF_STEP_LOADING) {
        if (!urdos_elf_expected_present(card, rec)) {
            urdos_elf_loading_status(card, rec);
            return urdos_elf_commit_step(card, rec) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        /* Page 16: "The OPEN shall check whether the new ELF version(s) complies(y) with the requirements described in section 3.2.4.1". */
        sw = conforming(card, rec);
        if (sw != URDOS_SW_OK) {
            return failed(card, rec, sw);
        }
        sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_INSTALL, (uint8_t)URDOS_ELF_STEP_INSTALL, 0u);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    if (rec->step == (uint8_t)URDOS_ELF_STEP_INSTALL) {
        /* Page 17: "restart installing new Application instances from the last one that failed to install". */
        for (i = rec->index; i < rec->saved_count; i++) {
            urdos_elf_saved *s = &rec->saved[i];

            if ((s->flags & URDOS_ELF_SAVED_INSTALLED) != 0u) {
                continue;
            }
            sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_INSTALL, (uint8_t)URDOS_ELF_STEP_INSTALL, i);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            /* "If, for any reason, the installation of an Application instance fails, ... the recovery procedure". */
            if (!install_one(card, rec, s)) {
                return failed(card, rec, (urdos_sw)URDOS_ELF_SW_WARN_UNKNOWN_RECOVERY);
            }
            s->flags = (uint8_t)(s->flags | URDOS_ELF_SAVED_INSTALLED);
        }
        sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE, (uint8_t)URDOS_ELF_STEP_RESTORE, 0u);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    if (rec->step == (uint8_t)URDOS_ELF_STEP_RESTORE) {
        /* Page 17: "in the same order as it invoked the onSave() method"; "If the onRestore() method throws an exception, ... the recovery procedure". */
        for (i = rec->index; i < rec->saved_count; i++) {
            uint8_t got;

            sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE, (uint8_t)URDOS_ELF_STEP_RESTORE, i);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            if (!instance_named(card, rec->owner, rec->saved[i].aid, rec->saved[i].aid_len, &e)) {
                return failed(card, rec, (urdos_sw)URDOS_ELF_SW_WARN_UNKNOWN_RECOVERY);
            }
            /*
             * Page 17: "the ownership of restored objects that originally belonged to the Application instances being
             * upgraded is automatically transferred to the new Application instances": what its root reaches of the
             * parked objects, before its onRestore() reads them (again after a cut: the step's commit was before).
             */
            if (rec->saved[i].root != 0u) {
                urdos_load_file_record le;
                const uint8_t *aid = NULL;
                uint8_t aid_len = 0u;

                expected(rec, rec->saved[i].request, &aid, &aid_len);
                if (!urdos_elf_load_file(card, rec->owner, aid, aid_len, &le) ||
                    urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_GIVE, &rec->saved[i].root, 1u, NULL, 0u, le.id, e.instance) !=
                        URDOS_APPLET_SAVED_OK) {
                    urdos_tx_doom(urdos_elf_tx(card));
                    return URDOS_SW_EXEC_MEMORY_PROBLEM;
                }
            }
            upgrading_set(&rec->request[rec->saved[i].request], (uint8_t)URDOS_ELF_PHASE_RESTORE, e.instance);
            got = urdos_applet_rt_upgrade_event(card, rec->owner, e.instance, URDOS_APPLET_UPGRADE_RESTORE, rec->saved[i].root, NULL, NULL);
            upgrading_end();
            if (got == URDOS_APPLET_UPGRADE_THREW || got == URDOS_APPLET_UPGRADE_FAULT) {
                return failed(card, rec, (urdos_sw)URDOS_ELF_SW_WARN_UNKNOWN_RECOVERY);
            }
        }
        /* "All session data shall be deleted": the saved roots go with the record's next state. */
        for (i = 0u; i < rec->saved_count; i++) {
            rec->saved[i].root = 0u;
        }
        sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_CONSOLIDATE, (uint8_t)URDOS_ELF_STEP_CONSOLIDATE, 0u);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        /*
         * Page 17: the heap's collector is invoked for every Application instance, to collect any possible
         * working data and non-restored (and now non-reachable) instance data: the roots are no longer held.
         */
        (void)urdos_applet_rt_saved(card, rec->owner, URDOS_APPLET_SAVED_COLLECT, NULL, 0u, NULL, 0u, 0u, 0u);
    }
    if (rec->step == (uint8_t)URDOS_ELF_STEP_CONSOLIDATE) {
        for (i = rec->index; i < rec->saved_count; i++) {
            sw = step(card, rec, (uint8_t)URDOS_ELF_INTERRUPTED_CONSOLIDATE, (uint8_t)URDOS_ELF_STEP_CONSOLIDATE, i);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            /* Page 17: "Any exception thrown by this method shall be caught and ignored". */
            if (instance_named(card, rec->owner, rec->saved[i].aid, rec->saved[i].aid_len, &e)) {
                upgrading_set(&rec->request[rec->saved[i].request], (uint8_t)URDOS_ELF_PHASE_RESTORE, e.instance);
                (void)urdos_applet_rt_upgrade_event(card, rec->owner, e.instance, URDOS_APPLET_UPGRADE_CONSOLIDATE, 0u, NULL, NULL);
                upgrading_end();
            }
        }
        sw = step(card, rec, (uint8_t)URDOS_ELF_UPGRADE_COMPLETED, (uint8_t)URDOS_ELF_STEP_COMPLETED, 0u);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    /* Table 4-10: "(Warning) Upgrade process completed using Recovery Procedure". */
    if (rec->status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED && (rec->flags & URDOS_ELF_RECORD_RECOVERY) != 0u) {
        return (urdos_sw)URDOS_ELF_SW_WARN_RECOVERED;
    }
    return URDOS_SW_OK;
}

/* ---- [abort] (pages 14, 15 and 18) ---- */

urdos_sw urdos_elf_run_abort(urdos_card *card, urdos_elf_record *rec)
{
    urdos_sw sw;

    switch (rec->status) {
    case URDOS_ELF_INTERRUPTED_INSTALL:
    case URDOS_ELF_INTERRUPTED_RESTORE:
    case URDOS_ELF_INTERRUPTED_CONSOLIDATE:
        /* Page 18: "All session data, saved instance data, new Application instances, and the new ELF version(s) shall be deleted". */
        sw = delete_expected(card, rec);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        break;
    default:
        /*
         * Page 14: "The ELF(s) and its (their) Application instances shall be left in their current states"; page 15: "all
         * session data and saved instance data shall be deleted".
         */
        break;
    }
    return ended(card, rec, URDOS_SW_OK);
}

/* ---- after a LOAD (clause 3.2.3) ---- */

bool urdos_elf_after_load(urdos_card *card, uint16_t owner, unsigned *sw)
{
    static urdos_elf_record rec;
    bool changed = false;

    *sw = URDOS_SW_OK;
    if (!urdos_elf_upgrade_on() || !urdos_elf_record_read(card, &rec) || rec.owner != owner ||
        (rec.status != (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE && rec.status != (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED)) {
        urdos_wipe(&rec, sizeof(rec));
        return false;
    }
    urdos_elf_loading_status(card, &rec);
    if (rec.status == (uint8_t)URDOS_ELF_WAITING_RESTORE && (rec.options & URDOS_ELF_OPTION_AUTO_RESTORE) != 0u) {
        /* Page 15: "the response to the last LOAD command shall not be returned immediately, but ... upon completion or failure". */
        *sw = urdos_elf_run_restore(card, &rec);
        changed = true;
    } else {
        changed = urdos_elf_record_write(card, &rec);
        if (!changed) {
            *sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* A session completed by the LOAD is reported once by the next [status] (page 28). */
    urdos_wipe(&rec, sizeof(rec));
    return changed;
}

#else /* URDOS_HAS_ELF_UPGRADE */

/* Without the process (core/src/elf_upgrade.c), no Restore Phase and no session to load for. */
bool urdos_elf_upgrade_context(uint8_t *major, uint8_t *minor, const uint8_t **aid, uint8_t *aid_len)
{
    (void)major;
    (void)minor;
    (void)aid;
    (void)aid_len;
    return false;
}

bool urdos_elf_after_load(urdos_card *card, uint16_t owner, unsigned *sw)
{
    (void)card;
    (void)owner;
    *sw = URDOS_SW_OK;
    return false;
}

#endif /* URDOS_HAS_ELF_UPGRADE */
