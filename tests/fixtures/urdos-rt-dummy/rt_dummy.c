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
 * UrdOS tests: the dummy applet runtime, a fixture of tests/test_rt_subproject.py, which copies this folder
 * to subprojects/urdos-rt of a copy of the tree. It is the least runtime behind urdos/applet_rt.h: the
 * stub's answers (core/src/applet_rt_none.c), except that it says it is built and gives a place, in which
 * nothing runs (so a load is refused as with no place). It takes every row of URDOS_APPLET_RT_CALLS by its
 * address, so that the compiled seam check (tools/applet_rt_seam.py --runtime-lib) finds each row used.
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/applet_rt.h"
#include "urdos/area.h"
#include "urdos/atr.h"
#include "urdos/cla.h"
#include "urdos/crypto.h"
#include "urdos/crypto_ext.h"
#include "urdos/ctlv.h"
#include "urdos/elf_upgrade.h"
#include "urdos/fs.h"
#include "urdos/platform.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/store.h"
#include "urdos/toolkit.h"
#include "urdos/tx.h"
#include "urdos/wipe.h"

/* The place: opaque to UrdOS, and nothing runs in it. */
struct urdos_applet_rt {
    uint8_t unused;
};
static urdos_applet_rt dummy_place;

/*
 * Every row of the calls table by its address (a conversion between function pointer types, never called), by its group:
 * the rows of elf_upgrade only where UrdOS builds them (urdos/elf_upgrade.h URDOS_HAS_ELF_UPGRADE; a cross build without
 * the option elf_upgrade has none of them).
 */
#define DUMMY_TAKE(fn) (void (*)(void))fn,
#define DUMMY_ROW_area DUMMY_TAKE
#define DUMMY_ROW_platform DUMMY_TAKE
#define DUMMY_ROW_store DUMMY_TAKE
#define DUMMY_ROW_tx DUMMY_TAKE
#define DUMMY_ROW_wipe DUMMY_TAKE
#define DUMMY_ROW_fs DUMMY_TAKE
#define DUMMY_ROW_cla DUMMY_TAKE
#define DUMMY_ROW_atr DUMMY_TAKE
#define DUMMY_ROW_internal DUMMY_TAKE
#define DUMMY_ROW_card DUMMY_TAKE
#define DUMMY_ROW_sd DUMMY_TAKE
#define DUMMY_ROW_sd_install DUMMY_TAKE
#if URDOS_HAS_ELF_UPGRADE
#define DUMMY_ROW_elf_upgrade DUMMY_TAKE
#else
#define DUMMY_ROW_elf_upgrade(fn)
#endif
#define DUMMY_ROW_scp81 DUMMY_TAKE
#define DUMMY_ROW_toolkit DUMMY_TAKE
#define DUMMY_ROW_ctlv DUMMY_TAKE
#define DUMMY_ROW_crypto DUMMY_TAKE
#define DUMMY_ROW_crypto_ext DUMMY_TAKE
#define DUMMY_ROW(group, fn) DUMMY_ROW_##group(fn)
static void (*const dummy_rows[])(void) = { URDOS_APPLET_RT_CALLS(DUMMY_ROW) };

/* ---- the registry: none ---- */

bool urdos_applet_rt_load_files_sound(const urdos_area *area)
{
    (void)area;
    return true;
}

bool urdos_applet_rt_load_file_at(const urdos_area *area, uint8_t place, urdos_load_file_record *out)
{
    (void)area;
    (void)place;
    (void)out;
    return false;
}

bool urdos_applet_rt_load_file_module(const urdos_area *area, const urdos_load_file_record *entry, uint8_t n, uint8_t *aid, uint8_t *aid_len)
{
    (void)area;
    (void)entry;
    (void)n;
    (void)aid;
    (void)aid_len;
    return false;
}

int urdos_applet_rt_load_file_count(const urdos_area *area)
{
    (void)area;
    return 0;
}

bool urdos_applet_rt_load_file_about(const urdos_area *area, const urdos_load_file_record *entry, urdos_load_file_about *out)
{
    (void)area;
    (void)entry;
    (void)out;
    return false;
}

urdos_load_file_status urdos_applet_rt_load_file_keep(urdos_area *area, uint32_t size, uint32_t *at)
{
    (void)area;
    (void)size;
    (void)at;
    return URDOS_LOAD_FILE_ERR_STATE;
}

urdos_load_file_status urdos_applet_rt_load_file_trim(urdos_area *area)
{
    (void)area;
    return URDOS_LOAD_FILE_OK;
}

urdos_load_file_status urdos_applet_rt_load_file_remove(urdos_area *area, uint8_t place)
{
    (void)area;
    (void)place;
    return URDOS_LOAD_FILE_ERR_PARAMETER;
}

urdos_load_file_status urdos_applet_rt_load_file_associate(urdos_area *area, uint8_t place, const uint8_t *sd_aid, uint8_t sd_aid_len)
{
    (void)area;
    (void)place;
    (void)sd_aid;
    (void)sd_aid_len;
    return URDOS_LOAD_FILE_ERR_PARAMETER;
}

urdos_area *urdos_applet_rt_load_file_area(urdos_platform *platform, uint16_t owner, urdos_area *look, uint16_t *table, uint16_t entries,
                                           bool *opened)
{
    (void)platform;
    (void)owner;
    (void)look;
    (void)table;
    (void)entries;
    if (opened != NULL) {
        *opened = false;
    }
    return NULL;
}

bool urdos_applet_rt_load_file_importers(struct urdos_card *card, const urdos_area *area, uint8_t place, uint16_t *importers)
{
    (void)card;
    (void)area;
    (void)place;
    *importers = 0u;
    return false;
}

urdos_loaded urdos_applet_rt_load_file_link(const urdos_load_target *target, uint32_t at, uint32_t size, const uint8_t *aid, uint8_t aid_len,
                                            const uint8_t *sd_aid, uint8_t sd_aid_len, urdos_load_file_record *entry,
                                            urdos_load_link_error *link_error)
{
    (void)target;
    (void)at;
    (void)size;
    (void)aid;
    (void)aid_len;
    (void)sd_aid;
    (void)sd_aid_len;
    memset(entry, 0, sizeof(*entry));
    memset(link_error, 0, sizeof(*link_error));
    link_error->reason = URDOS_LINK_NOT_BUILT;
    return URDOS_LOADED_LINK;
}

bool urdos_applet_rt_api_built(void *ctx, uint16_t api_row)
{
    (void)ctx;
    (void)api_row;
    return false;
}

bool urdos_applet_rt_api_every(void *ctx, uint16_t api_row)
{
    (void)ctx;
    (void)api_row;
    return false;
}

bool urdos_applet_rt_library_version(const uint8_t *aid, uint8_t aid_len, uint8_t *major, uint8_t *minor)
{
    (void)aid;
    (void)aid_len;
    (void)major;
    (void)minor;
    return false;
}

urdos_load_file_status urdos_applet_rt_image_add(urdos_area *area, const uint8_t *octets, uint32_t len, const uint8_t *sd_aid, uint8_t sd_aid_len,
                                                 urdos_load_file_record *entry, char *why, size_t why_room)
{
    static const char NONE[] = "this build has no applet runtime";

    (void)area;
    (void)octets;
    (void)len;
    (void)sd_aid;
    (void)sd_aid_len;
    memset(entry, 0, sizeof(*entry));
    if (why != NULL && why_room > 0u) {
        size_t n = (sizeof(NONE) < why_room) ? sizeof(NONE) : why_room;

        memcpy(why, NONE, n);
        why[n - 1u] = '\0';
    }
    return URDOS_LOAD_FILE_ERR_LINK;
}

/* ---- applet instances: none ---- */

urdos_applet_install_result urdos_applet_rt_install(struct urdos_card *card, const urdos_applet_install_request *request)
{
    (void)card;
    (void)request;
    return URDOS_APPLET_INSTALL_UNSUPPORTED;
}

bool urdos_applet_rt_applet_at(struct urdos_card *card, uint16_t owner, uint8_t index, urdos_applet_record *out)
{
    (void)card;
    (void)owner;
    (void)index;
    (void)out;
    return false;
}

bool urdos_applet_rt_applet_write(struct urdos_card *card, const urdos_applet_record *entry)
{
    (void)card;
    (void)entry;
    return false;
}

uint16_t urdos_applet_rt_applet_sequence(struct urdos_card *card, uint16_t owner, uint16_t instance)
{
    (void)card;
    (void)owner;
    (void)instance;
    return 0u;
}

bool urdos_applet_rt_applet_active(struct urdos_card *card, uint16_t owner, uint16_t instance, uint8_t channel)
{
    (void)card;
    (void)owner;
    (void)instance;
    (void)channel;
    return false;
}

bool urdos_applet_rt_instance_active(const struct urdos_card *card, uint16_t instance)
{
    (void)card;
    (void)instance;
    return false;
}

bool urdos_applet_rt_selection_restricted(struct urdos_card *card, uint16_t owner, uint16_t instance)
{
    (void)card;
    (void)owner;
    (void)instance;
    return false;
}

urdos_applet_delete_status urdos_applet_rt_applet_delete(struct urdos_card *card, uint16_t owner, const uint16_t *instances, uint8_t count,
                                                         uint8_t with_load_file, bool *uninstalled)
{
    (void)card;
    (void)owner;
    (void)instances;
    (void)count;
    (void)with_load_file;
    if (uninstalled != NULL) {
        *uninstalled = false;
    }
    return URDOS_APPLET_DELETE_PARAMETER;
}

urdos_applet_delete_status urdos_applet_rt_applet_delete_quiet(struct urdos_card *card, uint16_t owner, const uint16_t *instances, uint8_t count,
                                                               uint8_t with_load_file, bool *uninstalled)
{
    return urdos_applet_rt_applet_delete(card, owner, instances, count, with_load_file, uninstalled);
}

urdos_applet_delete_status urdos_applet_rt_load_file_delete(struct urdos_card *card, uint16_t owner, urdos_area *heap, urdos_area *area,
                                                            uint8_t place)
{
    (void)card;
    (void)owner;
    (void)heap;
    (void)area;
    (void)place;
    return URDOS_APPLET_DELETE_PARAMETER;
}

uint8_t urdos_applet_rt_process_data(struct urdos_card *card, uint16_t owner, uint16_t instance, const uint8_t *command, uint16_t len, uint8_t *out,
                                     uint16_t out_room, uint16_t *out_len, uint16_t *sw)
{
    (void)card;
    (void)owner;
    (void)instance;
    (void)command;
    (void)len;
    (void)out;
    (void)out_room;
    (void)sw;
    if (out_len != NULL) {
        *out_len = 0u;
    }
    return URDOS_APPLET_PROCESS_NONE;
}

uint8_t urdos_applet_rt_upgrade_event(struct urdos_card *card, uint16_t owner, uint16_t instance, uint8_t event, uint16_t arg,
                                      uint16_t *returned, uint16_t *returned_package)
{
    (void)card;
    (void)owner;
    (void)instance;
    (void)event;
    (void)arg;
    (void)returned;
    (void)returned_package;
    return URDOS_APPLET_UPGRADE_NOT_LISTENING;
}

uint8_t urdos_applet_rt_saved(struct urdos_card *card, uint16_t owner, uint8_t op, const uint16_t *roots, uint8_t count, const uint16_t *packages,
                              uint8_t npackages, uint16_t to_package, uint16_t to_instance)
{
    (void)card;
    (void)owner;
    (void)op;
    (void)roots;
    (void)count;
    (void)packages;
    (void)npackages;
    (void)to_package;
    (void)to_instance;
    return URDOS_APPLET_SAVED_FAULT;
}

uint32_t urdos_applet_rt_volatile_available(struct urdos_card *card)
{
    (void)card;
    return 0u;
}

bool urdos_applet_rt_installing_attach(struct urdos_card *card, uint16_t owner, urdos_area *package, urdos_area *heap)
{
    (void)card;
    (void)owner;
    (void)package;
    (void)heap;
    return false;
}

void urdos_applet_rt_installing_detach(struct urdos_card *card)
{
    (void)card;
}

bool urdos_applet_rt_installing_find(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint16_t *instance)
{
    (void)card;
    (void)aid;
    (void)aid_len;
    (void)instance;
    return false;
}

bool urdos_applet_rt_installing_life_cycle(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint8_t life_cycle)
{
    (void)card;
    (void)aid;
    (void)aid_len;
    (void)life_cycle;
    return false;
}

/* ---- the card's life: no place ---- */

bool urdos_applet_rt_built(void)
{
    return true;
}

urdos_applet_rt *urdos_applet_rt_port(bool every_api)
{
    (void)every_api;
    return &dummy_place;
}

urdos_applet_rt *urdos_applet_rt_for_test(uint8_t which, bool runtime, uint16_t units, bool (*built)(void *ctx, uint16_t api_row), void *built_ctx,
                                          bool extras)
{
    (void)which;
    (void)runtime;
    (void)units;
    (void)built;
    (void)built_ctx;
    (void)extras;
    return &dummy_place;
}

void urdos_applet_rt_set_built(urdos_applet_rt *rt, bool (*built)(void *ctx, uint16_t api_row), void *built_ctx)
{
    (void)rt;
    (void)built;
    (void)built_ctx;
}

void urdos_applet_rt_attach(struct urdos_card *card, urdos_applet_rt_on_fault *on_fault)
{
    (void)card;
    (void)on_fault;
}

void urdos_applet_rt_detach(struct urdos_card *card)
{
    (void)card;
}

void urdos_applet_rt_areas(struct urdos_card *card)
{
    (void)card;
}

urdos_area *urdos_applet_rt_area(const struct urdos_card *card, uint16_t owner, urdos_area_kind kind)
{
    (void)card;
    (void)owner;
    (void)kind;
    return NULL;
}

void urdos_applet_rt_reset(struct urdos_card *card, urdos_applet_rt_on_fault *on_fault)
{
    (void)card;
    (void)on_fault;
}

void urdos_applet_rt_wipe(struct urdos_card *card)
{
    (void)card;
}

void urdos_applet_rt_command_begins(struct urdos_card *card)
{
    (void)card;
}

bool urdos_applet_rt_fault(struct urdos_card *card, uint8_t source)
{
    (void)card;
    (void)source;
    return false;
}

bool urdos_applet_rt_runs(const urdos_applet_rt *rt)
{
    (void)rt;
    return false;
}

bool urdos_applet_rt_locked(const urdos_applet_rt *rt)
{
    (void)rt;
    return false;
}

/* ---- the card's fault count: UrdOS's own, core/src/fault_count.c, the same in every build ---- */

/* ---- commands: none reaches an applet ---- */

bool urdos_applet_rt_routes(const struct urdos_card *card, const uint8_t *apdu, size_t len, bool card_command)
{
    (void)card;
    (void)apdu;
    (void)len;
    (void)card_command;
    return false;
}

uint16_t urdos_applet_rt_process(struct urdos_card *card, const struct urdos_command *cmd, struct urdos_response *resp)
{
    (void)card;
    (void)cmd;
    (void)resp;
    return URDOS_SW_INS_NOT_SUPPORTED;
}

void urdos_applet_rt_before_command(struct urdos_card *card)
{
    (void)card;
}

bool urdos_applet_rt_default_pending(struct urdos_card *card)
{
    (void)card;
    return false;
}

uint16_t urdos_applet_rt_select(struct urdos_card *card, const struct urdos_command *cmd, struct urdos_response *resp, bool *applet)
{
    (void)card;
    (void)cmd;
    (void)resp;
    *applet = false;
    return URDOS_SW_OK;
}

uint16_t urdos_applet_rt_after_select(struct urdos_card *card, const struct urdos_selection *before, const struct urdos_command *cmd,
                                      struct urdos_response *resp, uint16_t sw)
{
    (void)card;
    (void)before;
    (void)cmd;
    (void)resp;
    return sw;
}

uint16_t urdos_applet_rt_channel_opened(struct urdos_card *card, uint8_t channel)
{
    (void)card;
    (void)channel;
    return URDOS_SW_OK;
}

void urdos_applet_rt_channel_closing(struct urdos_card *card, uint8_t channel)
{
    (void)card;
    (void)channel;
}

bool urdos_applet_rt_holds_file(const struct urdos_card *card, urdos_node file)
{
    (void)card;
    (void)file;
    return false;
}

void urdos_applet_rt_admin_session_ended(struct urdos_card *card, uint16_t instance, const uint8_t *aid, uint8_t aid_len, uint8_t end)
{
    (void)card;
    (void)instance;
    (void)aid;
    (void)aid_len;
    (void)end;
}

size_t urdos_applet_rt_probe(struct urdos_card *card, const uint8_t *in, size_t len)
{
    size_t n;
    size_t taken = 0u;

    (void)card;
    (void)in;
    (void)len;
    for (n = 0u; n < sizeof(dummy_rows) / sizeof(dummy_rows[0]); n++) {
        taken += dummy_rows[n] != NULL ? 1u : 0u;
    }
    return taken;
}
