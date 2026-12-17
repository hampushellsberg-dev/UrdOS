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
 * UrdOS: PE-Application of a profile package (TCA eUICC Profile Package v3.4.1 clause 8.7, pages 59 to 61),
 * through the step every load ends in (core/src/sd_load.c, urdos_load_link): its ApplicationLoadPackage is a LOAD
 * whose Load File Data Block comes whole in loadBlockObject (clause 8.7.2: "The only difference to the GP Load Command is
 * that the complete load block is provided within the "loadBlockObject" parameter"), into the package area of the
 * profile being installed, associated with securityDomainAID or by default the MNO-SD.
 *
 * The octets of loadBlockObject are kept in the profile's package area as they come (the package arrives in segments
 * over many commands), and linked when loadBlock ends. What is written goes with the profile when its installation does
 * not end: the profile's record says "installing" until the last segment, and a profile that is dropped takes its areas
 * with it (urdos/platform.h).
 *
 * A315: each ApplicationInstance of instanceList (clause 8.7.3) is INSTALL [for install] (and make selectable)
 * of the installing profile, made inside the download's command in a third runtime space that holds that
 * profile's heap and code beside the enabled profile's (urdos_applet_rt_installing_attach), whatever profile
 * is enabled; associated with the MNO-SD or extraditeSecurityDomainAID, which has to be PERSONALIZED; its life
 * cycle state the one given; its processData strings given one by one to the instance's processData
 * (Application or Personalization interface, urdos_applet_rt_process_data). What the instance registers is
 * dormant until its profile is enabled (the Toolkit Registry record, its selectability).
 *
 * An ApplicationInstance of the resident ARA's load file 'A00000015141434C' needs no load block and no runtime
 * (clause 8.7.1, page 59: "A preloaded application shall be installed which only requires an"
 * ApplicationInstance). It is made on the profile's file system (core/src/ara_install.c), the profile's ARA-M
 * instance for the module's AID and an ARA-C for any other, and each processData string is one STORE DATA of SEAC
 * Table 5-1 that stores a rule. A load block of that load file is refused bad-values: the card's ARA is its own.
 */
#include <string.h>

#include "ara_install.h"
#include "pkg.h"
#include "sd_load.h"
#include "urdos/area.h"
#include "urdos/crypto.h"
#include "urdos/crypto_sha1.h"
#include "urdos/domain.h"
#include "urdos/wipe.h"
#include "urdos/applet_rt.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"

/* PE-Application's members after its header (clause 8.7.1, AUTOMATIC TAGS): loadBlock [1], instanceList [2]. */
#define APP_LOAD_BLOCK 1u
#define APP_INSTANCE_LIST 2u
/* ApplicationLoadPackage's members (clause 8.7.2) by position, and their tags. */
#define LB_PACKAGE_AID 1u
#define LB_SD_AID 2u
#define LB_CODE_LIMIT 3u
#define LB_VOLATILE_LIMIT 4u
#define LB_DATA_LIMIT 5u
#define LB_HASH 6u
#define LB_OBJECT 7u
#define LB_NONE 0xFFu
#define LB_MANDATORY ((1u << LB_PACKAGE_AID) | (1u << LB_OBJECT))
#define DER_APPLICATION 0x40u
#define TAG_AID URDOS_DER_TAG(DER_APPLICATION, 15u)      /* [APPLICATION 15] '4F' */
#define TAG_C6 URDOS_DER_TAG(URDOS_DER_PRIVATE, 6u)      /* [PRIVATE 6] 'C6' */
#define TAG_C7 URDOS_DER_TAG(URDOS_DER_PRIVATE, 7u)
#define TAG_C8 URDOS_DER_TAG(URDOS_DER_PRIVATE, 8u)
#define TAG_HASH URDOS_DER_TAG(URDOS_DER_PRIVATE, 1u)    /* [PRIVATE 1] 'C1' */
#define TAG_OBJECT URDOS_DER_TAG(URDOS_DER_PRIVATE, 4u)  /* [PRIVATE 4] 'C4' */
#define AID_MIN 5u
#define AID_MAX 16u
#define MNO_SD 0u
/* The rooms a profile's area gets when its first load makes it (as sd_load.c's, the image tool's: 128 and 256 units). */
#define PACKAGE_ROOM URDOS_LOAD_FILE_AREA_ROOM
#define HEAP_ROOM 256u
/* "'FFFF' ... shall be ignored" (CIC v2.1 clause 5.8.3.4, page 53), as for INSTALL [for load]. */
#define LIMIT_IGNORED 0xFFFFu

static urdos_install_app *app_of(urdos_install *install)
{
    return &install->app;
}

/* ---- the members of an ApplicationInstance (clause 8.7.3), the generated tables of the module ---- */

typedef struct {
    uint8_t form;
    uint8_t number;
    bool optional;
} member_row;

#define ROW(NAME, FORM, NUMBER, OPTIONAL) { FORM, NUMBER, OPTIONAL },
static const member_row INSTANCE_ROWS[] = { URDOS_SAIP_INSTANCE_TABLE(ROW) };
static const member_row SYSTEM_ROWS[] = { URDOS_SAIP_SYSTEM_PARAMETERS_TABLE(ROW) };
static const member_row UICC_ROWS[] = { URDOS_SAIP_UICC_PARAMETERS_TABLE(ROW) };
static const member_row CRT_ROWS[] = { URDOS_SAIP_CONTROL_REFERENCE_TABLE(ROW) };
#undef ROW
enum {
#define POS(NAME, FORM, NUMBER, OPTIONAL) IN_##NAME,
    URDOS_SAIP_INSTANCE_TABLE(POS) IN_COUNT
};
#undef POS
enum {
#define POS(NAME, FORM, NUMBER, OPTIONAL) SYS_##NAME,
    URDOS_SAIP_SYSTEM_PARAMETERS_TABLE(POS) SYS_COUNT
#undef POS
};
enum {
#define POS(NAME, FORM, NUMBER, OPTIONAL) UICC_##NAME,
    URDOS_SAIP_UICC_PARAMETERS_TABLE(POS) UICC_COUNT
#undef POS
};
#define ROWS(t) ((uint8_t)(sizeof(t) / sizeof((t)[0])))
#define NONE 0xFFu
/* TS 102 226 v19 clause 8.2.1.3.2.1: the members of 'EA' INSTALL takes, in the order of UICCApplicationParameters. */
static const uint8_t EA_TAGS[3] = { 0x80u, 0x81u, 0x82u };
/* GPCS v2.4 Table 11-4 (page 158): an application's life cycle: INSTALLED, or SELECTABLE with b4 to b7 its own; b8 LOCKED. */
#define LCS_INSTALLED 0x03u
#define LCS_SELECTABLE 0x07u
#define LCS_LOCKED 0x80u
#define C9_MAX 127u
#define PROVIDER_MAX 16u

/*
 * The position of a member after `last` (NONE: none read yet): the first row from there whose tag it is, every optional
 * row before it passed over. NONE for a tag no row from there has; *unknown says it is no row's at all.
 */
static uint8_t position_of(const member_row *rows, uint8_t n, uint8_t last, urdos_der_tag tag, bool *unknown)
{
    uint8_t p;

    *unknown = true;
    for (p = 0u; p < n; p++) {
        if (rows[p].form == (URDOS_DER_FORM(tag) & 0xE0u) && rows[p].number == URDOS_DER_NUMBER(tag)) {
            *unknown = false;
        }
    }
    for (p = (last == NONE) ? 0u : (uint8_t)(last + 1u); p < n; p++) {
        if (rows[p].form == (URDOS_DER_FORM(tag) & 0xE0u) && rows[p].number == URDOS_DER_NUMBER(tag)) {
            return p;
        }
        if (!rows[p].optional) {
            return NONE;
        }
    }
    return NONE;
}

void urdos_pkg_app_begin(urdos_install *install)
{
    memset(&install->app, 0, sizeof(install->app));
    install->app.member = LB_NONE;
}

bool urdos_pkg_app_element(urdos_install *install)
{
    if (install->element != URDOS_SAIP_ELEMENT_APPLICATION) {
        return true;
    }
    urdos_pkg_app_begin(install);
    /*
     * Clause 8.11: "runtime-not-supported": "the runtime environment required ... by the application
     * present in a "PE-Application" is not supported by the eUICC". An installation the card gave no
     * runtime to (no platform, the image tool's file system) has none: answered at the first thing that
     * is not an instance of the resident ARA, or at the element's end when it made none (runtime_free).
     */
    install->app.no_runtime = install->apps.platform == NULL || install->apps.rt == NULL;
    return true;
}

/* The profile's area of `kind`, opened on `table`: made (with `room` units) when the profile has none and `room` says so. */
static bool area_open(urdos_install *install, urdos_area_kind kind, uint16_t room, urdos_area *area, uint16_t *table, uint16_t entries)
{
    uint16_t has = 0u;
    uint32_t extent = 0u;

    memset(area, 0, sizeof(*area));
    if (!urdos_platform_area_info(install->apps.platform, install->apps.slot, kind, &has, &extent) &&
        (room == 0u || urdos_platform_area_create(install->apps.platform, install->apps.slot, kind, room) != URDOS_PLATFORM_OK)) {
        return false;
    }
    return urdos_platform_area_open(install->apps.platform, install->apps.slot, kind, area, table, entries) == URDOS_PLATFORM_OK;
}

/* A Memory Management data object as INSTALL [for load] has it (GPCS v2.4 page 196): two octets, or four above 32767. */
static bool memory_value(const urdos_der_event *event, uint32_t *value)
{
    if (event->kind != URDOS_DER_VALUE) {
        return false;
    }
    if (event->size == 2u) {
        *value = ((uint32_t)event->data[0] << 8) | event->data[1];
        return true;
    }
    if (event->size == 4u) {
        *value = ((uint32_t)event->data[0] << 24) | ((uint32_t)event->data[1] << 16) | ((uint32_t)event->data[2] << 8) | event->data[3];
        return *value > 0x7FFFu;
    }
    return false;
}

/* The octets a profile's area of `kind` can still take (its room past its extent, or the room the load would make it with). */
static uint32_t room_left(const urdos_install *install, urdos_area_kind kind, uint16_t default_room)
{
    uint16_t room = 0u;
    uint32_t extent = 0u;

    if (!urdos_platform_area_info(install->apps.platform, install->apps.slot, kind, &room, &extent)) {
        room = default_room;
        extent = 0u;
    }
    return ((uint32_t)room * install->apps.platform->unit > extent) ? (uint32_t)room * install->apps.platform->unit - extent : 0u;
}

/*
 * Whether the associated domain asks for what a loadBlockObject cannot be: a Load File Data Block in
 * cipher (GPCS v2.4 clause 9.3.5, page 110, the Ciphered Load File Data Block privilege).
 * loadBlockObject is [PRIVATE 4], the tag 'C4' of the block in clear (clause 8.7.2: "The only difference
 * to the GP Load Command is that the complete load block is provided"), so such a load is refused. A DAP
 * is not asked: "DAP verification shall not apply during the installation of the Profile Package on the
 * eUICC" (TCA v3.4.1 clause 8.6.3, page 57), the domain's DAP Verification and a Mandated DAP of the
 * profile's domains included; LOAD after the installation verifies them (core/src/sd_load.c).
 */
static bool cipher_asked(const urdos_sd *associated)
{
    return urdos_privilege_held(associated->privileges, (uint32_t)URDOS_PRIV_CIPHERED_LOAD_FILE_DATA_BLOCK);
}

/* The domain the package is associated with: securityDomainAID, else the MNO-SD (clause 8.7.2, page 60). */
static bool associated_of(urdos_install *install, urdos_sd *sd)
{
    urdos_install_app *a = app_of(install);
    uint8_t index = MNO_SD;

    if (a->sd_aid_len != 0u && !urdos_sd_by_aid(install->fs, a->sd_aid, a->sd_aid_len, &index)) {
        return false;
    }
    return urdos_sd_read(install->fs, index, sd) && (a->sd_aid_len == 0u || sd->aid_len == a->sd_aid_len);
}

/* loadBlockObject's first octets: where the octets will be kept (urdos_applet_rt_load_file_keep), the room asked checked. */
static urdos_der_verdict object_begins(urdos_install *install, uint32_t size)
{
    urdos_install_app *a = app_of(install);
    urdos_sd associated;
    urdos_area area;
    uint16_t table[PACKAGE_ROOM];
    urdos_load_file_status kept;

    if (size == 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /* "Usage rules: This PE shall be used after the security domain to which the application instance is associated" is made. */
    if (!associated_of(install, &associated)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (cipher_asked(&associated)) {
        return urdos_pkg_answer(install, URDOS_PE_FEATURE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    if (!area_open(install, URDOS_AREA_PACKAGE, PACKAGE_ROOM, &area, table, PACKAGE_ROOM)) {
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    }
    kept = urdos_applet_rt_load_file_keep(&area, size, &a->at);
    urdos_platform_area_close(&area);
    if (kept != URDOS_LOAD_FILE_OK) {
        return urdos_pkg_give_up(install, (kept == URDOS_LOAD_FILE_ERR_FULL || kept == URDOS_LOAD_FILE_ERR_PARAMETER) ? URDOS_PE_NOT_ENOUGH_MEMORY
                                                                                                                       : URDOS_PE_MEMORY_FAILURE);
    }
    a->size = size;
    a->staged = 0u;
    return URDOS_DER_GO;
}

/* A piece of loadBlockObject, written where its octets are kept. */
static urdos_der_verdict object_piece(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);
    urdos_area area;
    uint16_t table[PACKAGE_ROOM];
    urdos_platform_error written = URDOS_PLATFORM_ERR_STATE;
    uint32_t at = (event->kind == URDOS_DER_PIECE) ? event->at : 0u;

    if (at != a->staged || event->size > a->size - a->staged) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (area_open(install, URDOS_AREA_PACKAGE, 0u, &area, table, PACKAGE_ROOM)) {
        written = urdos_area_write(&area, a->at + at, event->data, event->size);
        urdos_platform_area_close(&area);
    }
    if (written != URDOS_PLATFORM_OK) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    a->staged += event->size;
    return URDOS_DER_GO;
}

static urdos_der_verdict load_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);
    uint8_t position;
    uint32_t value = 0u;

    /*
     * A load block of the resident ARA's load file, bad-values; any load block of
     * an installation without a runtime, runtime-not-supported for the element.
     */
    if (event->kind == URDOS_DER_VALUE && event->tag == TAG_AID && a->seen == 0u && urdos_ara_is_load_file(event->data, event->size)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (a->no_runtime) {
        return urdos_pkg_answer(install, URDOS_PE_RUNTIME_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    /* The rest of a value that comes in pieces: only loadBlockObject is that long. */
    if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
        return (a->member == LB_OBJECT) ? object_piece(install, event) : URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_ENTER) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    switch (event->tag) {
    case TAG_AID:
        position = ((a->seen & (1u << LB_PACKAGE_AID)) == 0u) ? (uint8_t)LB_PACKAGE_AID : (uint8_t)LB_SD_AID;
        break;
    case TAG_C6:
        position = LB_CODE_LIMIT;
        break;
    case TAG_C7:
        position = LB_VOLATILE_LIMIT;
        break;
    case TAG_C8:
        position = LB_DATA_LIMIT;
        break;
    case TAG_HASH:
        position = LB_HASH;
        break;
    case TAG_OBJECT:
        position = LB_OBJECT;
        break;
    default:
        /* Clause 8.11: invalid-parameter "shall be used when the eUICC encounters an unknown tag inside a PE". */
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    /* The members of a SEQUENCE in the order of its definition, each once. */
    if (a->seen != 0u && position <= a->member) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    a->seen = (uint8_t)(a->seen | (1u << position));
    a->member = position;
    switch (position) {
    case LB_PACKAGE_AID:
    case LB_SD_AID:
        /* ApplicationIdentifier: 5 to 16 octets (GPCS v2.4 Table 11-42's AIDs). */
        if (event->kind != URDOS_DER_VALUE || event->size < AID_MIN || event->size > AID_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (position == LB_PACKAGE_AID) {
            a->aid_len = (uint8_t)event->size;
            memcpy(a->aid, event->data, event->size);
        } else {
            a->sd_aid_len = (uint8_t)event->size;
            memcpy(a->sd_aid, event->data, event->size);
        }
        return URDOS_DER_GO;
    case LB_CODE_LIMIT:
    case LB_VOLATILE_LIMIT:
    case LB_DATA_LIMIT:
        /*
         * "may be ignored by the eUICC in case they are not supported" (page 60). 'C6' and 'C8' are checked as INSTALL
         * [for load] checks them; 'C7', the volatile one, is not supported and is read over.
         */
        if (!memory_value(event, &value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (value != LIMIT_IGNORED && position != LB_VOLATILE_LIMIT &&
            value > room_left(install, (position == LB_CODE_LIMIT) ? URDOS_AREA_PACKAGE : URDOS_AREA_HEAP,
                              (position == LB_CODE_LIMIT) ? PACKAGE_ROOM : HEAP_ROOM)) {
            return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
        }
        return URDOS_DER_GO;
    case LB_HASH:
        /*
         * "may be ignored by the eUICC in case they are not supported": a SHA-256 value (UICC Configuration
         * v2.0 clause 3.1.7) is verified, and a SHA-1 one (A14), which TCA test profiles carry (the test
         * specification v3.4's PE-Application-12, case 8.2.7.14) and SGP.22 v2.7 clause 2.4.11 has the eUICC
         * support; one of another length (SHA-384, SHA-512: no streaming hash of them on the card) is ignored.
         */
        if (event->kind == URDOS_DER_VALUE && (event->size == URDOS_SHA256_LEN || event->size == URDOS_SHA1_LEN)) {
            a->hash_given = true;
            a->hash_len = (uint8_t)event->size;
            memcpy(a->hash, event->data, event->size);
        }
        return URDOS_DER_GO;
    default:
        if (object_begins(install, event->length) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        /* An element that is not mandated and asks for what B5 builds is passed over (the answer said so). */
        if (install->passing) {
            return URDOS_DER_GO;
        }
        return object_piece(install, event);
    }
}

/*
 * A SHA-1 hashValue against the Load File Data Block (GPCS v2.4 section C.2, page 253: the digest "excluding tag 'C4'
 * and its length", which loadBlockObject's value is). True when it holds; `failed` says whether the reading failed.
 */
static bool sha1_holds(urdos_area *package, const urdos_install_app *a, bool *failed)
{
    /* The kept loadBlockObject, read for its SHA-1 as a span of the package area (as sd_load.c reads it for SHA-256). */
    urdos_area_span k = { package, a->at, a->size };
    uint8_t digest[URDOS_SHA1_LEN];
    bool same;

    *failed = !urdos_sha1_read(urdos_area_span_read, &k, a->size, digest);
    same = !*failed && urdos_same_octets(digest, a->hash, URDOS_SHA1_LEN);
    urdos_wipe(digest, sizeof(digest));
    return same;
}

/* The heap of the profile being installed, for urdos_load_link: opened (made when there is none) on the caller's table. */
typedef struct {
    urdos_install *install;
    urdos_area area;
    uint16_t *table;
} heap_place;

static urdos_area *heap_of(void *ctx)
{
    heap_place *h = ctx;

    return area_open(h->install, URDOS_AREA_HEAP, HEAP_ROOM, &h->area, h->table, HEAP_ROOM) ? &h->area : NULL;
}

/* The status a refused load answers (clause 8.11's values; "lib-not-supported" for a library the application needs). */
static uint16_t status_of(urdos_loaded loaded, const urdos_load_link_error *e)
{
    switch (loaded) {
    case URDOS_LOADED_FULL:
    case URDOS_LOADED_LIMIT:
        return URDOS_PE_NOT_ENOUGH_MEMORY;
    case URDOS_LOADED_LINK:
        switch (e->reason) {
        case URDOS_LINK_IMPORT_UNKNOWN:
        case URDOS_LINK_IMPORT_VERSION:
            /* "a library indicated ... or required by the application present in a "PE-Application" is not available". */
            return URDOS_PE_LIB_NOT_SUPPORTED;
        case URDOS_LINK_NOT_BUILT:
            /* A row of the resident API the runtime does not have: the runtime the application requires is not this card's. */
            return URDOS_PE_RUNTIME_NOT_SUPPORTED;
        case URDOS_LINK_STORE:
        case URDOS_LINK_LIMIT:
            return URDOS_PE_NOT_ENOUGH_MEMORY;
        default:
            return URDOS_PE_BAD_VALUES;
        }
    case URDOS_LOADED_HASH:
    case URDOS_LOADED_AID:
    case URDOS_LOADED_FORMAT:
        return URDOS_PE_BAD_VALUES;
    default:
        return URDOS_PE_MEMORY_FAILURE;
    }
}

/* loadBlock has ended: its mandatory members there, the load file whole, linked into the profile's registry. */
static urdos_der_verdict load_block_ends(urdos_install *install)
{
    urdos_install_app *a = app_of(install);
    urdos_sd associated;
    urdos_area package;
    uint16_t package_table[PACKAGE_ROOM];
    uint16_t heap_table[HEAP_ROOM];
    heap_place heap;
    urdos_load_target t;
    urdos_load_file_record entry;
    urdos_load_link_error e;
    uint8_t digest[URDOS_SHA256_LEN];
    urdos_loaded loaded;

    a->member = LB_NONE;
    if ((a->seen & LB_MANDATORY) != LB_MANDATORY || a->staged != a->size) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (!associated_of(install, &associated)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (!area_open(install, URDOS_AREA_PACKAGE, 0u, &package, package_table, PACKAGE_ROOM)) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    memset(&heap, 0, sizeof(heap));
    heap.install = install;
    heap.table = heap_table;
    memset(&t, 0, sizeof(t));
    t.package = &package;
    t.heap = heap_of;
    t.heap_ctx = &heap;
    t.rt = install->apps.rt;
    /* A SHA-1 value is held here, before the link; a SHA-256 one by the link itself, as LOAD's. */
    if (a->hash_given && a->hash_len == URDOS_SHA1_LEN) {
        bool failed = false;

        if (!sha1_holds(&package, a, &failed)) {
            urdos_platform_area_close(&package);
            return urdos_pkg_answer(install, failed ? URDOS_PE_MEMORY_FAILURE : URDOS_PE_BAD_VALUES) ? URDOS_DER_GO : URDOS_DER_STOP;
        }
    }
    loaded = urdos_load_link(&t, a->at, a->size, a->aid, a->aid_len, associated.aid, associated.aid_len,
                             (a->hash_given && a->hash_len == URDOS_SHA256_LEN) ? a->hash : NULL, digest, &entry, &e);
    if (heap.area.open) {
        urdos_platform_area_close(&heap.area);
    }
    urdos_platform_area_close(&package);
    if (loaded == URDOS_LOADED) {
        return URDOS_DER_GO;
    }
    /* A status the table does not let the installation go on with ends it; one it does passes over the element's rest. */
    return urdos_pkg_answer(install, status_of(loaded, &e)) ? URDOS_DER_GO : URDOS_DER_STOP;
}

/* ---- instanceList (clause 8.7.3) ---- */

/* Where an instance is made and given its processData: the installing profile's areas, attached in the third space. */
typedef struct {
    urdos_area package;
    urdos_area heap;
    uint16_t package_table[PACKAGE_ROOM];
    uint16_t heap_table[HEAP_ROOM];
} instance_place;

/* The profile's package area (it holds the load file) and its heap (made when it has none), attached; false: neither. */
static bool place_open(urdos_install *install, instance_place *pl)
{
    if (!area_open(install, URDOS_AREA_PACKAGE, 0u, &pl->package, pl->package_table, PACKAGE_ROOM)) {
        return false;
    }
    if (!area_open(install, URDOS_AREA_HEAP, HEAP_ROOM, &pl->heap, pl->heap_table, HEAP_ROOM)) {
        urdos_platform_area_close(&pl->package);
        return false;
    }
    if (!urdos_applet_rt_installing_attach(install->apps.card, install->apps.slot, &pl->package, &pl->heap)) {
        urdos_platform_area_close(&pl->heap);
        urdos_platform_area_close(&pl->package);
        return false;
    }
    return true;
}

static void place_close(urdos_install *install, instance_place *pl)
{
    urdos_applet_rt_installing_detach(install->apps.card);
    urdos_platform_area_close(&pl->heap);
    urdos_platform_area_close(&pl->package);
}

/* What a refused INSTALL check answers in clause 8.11's words. */
static uint16_t status_of_sw(urdos_sw sw)
{
    switch (sw) {
    case URDOS_SW_NOT_ENOUGH_MEMORY:
        return URDOS_PE_NOT_ENOUGH_MEMORY;
    case URDOS_SW_EXEC_MEMORY_PROBLEM:
        return URDOS_PE_MEMORY_FAILURE;
    default:
        /* A value out of what INSTALL takes: a TAR or item identifier taken, an AID in use, privileges, 'EA'. */
        return URDOS_PE_BAD_VALUES;
    }
}

/* What a refused install answers (urdos/applet_rt.h). */
static uint16_t status_of_install(urdos_applet_install_result r)
{
    switch (r) {
    case URDOS_APPLET_INSTALL_FULL:
        return URDOS_PE_NOT_ENOUGH_MEMORY;
    case URDOS_APPLET_INSTALL_FAULT:
    case URDOS_APPLET_INSTALL_STORAGE:
        return URDOS_PE_MEMORY_FAILURE;
    case URDOS_APPLET_INSTALL_NOT_BUILT:
        return URDOS_PE_RUNTIME_NOT_SUPPORTED;
    default:
        /* No such load file or class, the AID in use, install() threw or did not register, the toolkit parameters (TAR taken). */
        return URDOS_PE_BAD_VALUES;
    }
}

/* An empty urdos_ara_env on the installing profile's file system, for an instance of the resident ARA. */
static urdos_ara_env ara_env(urdos_install *install)
{
    urdos_ara_env env;

    memset(&env, 0, sizeof(env));
    env.fs = install->fs;
    env.scratch = install->ara_scratch;
    return env;
}

/*
 * An instance of the resident ARA. Its domain as another applet instance's (PERSONALIZED, invalid-parameter);
 * no toolkit, access or implicit selection parameters (bad-values, as tools/upp2prov.py refuses them); an
 * ARA-C's AID free in the profile (its domains, load files and applets, urdos_sd_install_instance_checks when
 * it has applet runtime's content) and on the platform (the ISD-A and its ARA-Cs).
 */
static urdos_der_verdict ara_make(urdos_install *install, uint8_t sd_index)
{
    urdos_install_app *a = app_of(install);
    urdos_ara_env env = ara_env(install);
    urdos_ara_instance_spec spec;
    urdos_sd other;
    uint8_t found = 0u;
    uint16_t room = 0u;
    uint32_t extent = 0u;
    urdos_sw sw;

    if (a->instance.u.p.ea_len != 0u || a->instance.implicit_count != 0u || a->instance.provider_len != 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (env.scratch == NULL) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    if (!urdos_ara_is_module(a->instance.aid, a->instance.aid_len)) {
        if (urdos_domain_aid_reserved(a->instance.aid, a->instance.aid_len) ||
            (urdos_sd_by_aid(install->fs, a->instance.aid, a->instance.aid_len, &found) && urdos_sd_read(install->fs, found, &other) &&
             other.aid_len == a->instance.aid_len) ||
            (install->platform_fs != NULL &&
             ((urdos_sd_by_aid(install->platform_fs, a->instance.aid, a->instance.aid_len, &found) && urdos_sd_read(install->platform_fs, found, &other) &&
               other.aid_len == a->instance.aid_len) ||
              urdos_ara_find(install->platform_fs, a->instance.aid, a->instance.aid_len, &found)))) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /* The profile's load files and applets are in its package area: none to clash with while it has none. */
        if (!a->no_runtime && install->apps.card != NULL &&
            urdos_platform_area_info(install->apps.platform, install->apps.slot, URDOS_AREA_PACKAGE, &room, &extent)) {
            instance_place pl;

            if (!place_open(install, &pl)) {
                return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
            }
            sw = urdos_sd_install_instance_checks(install->apps.card, install->fs, install->apps.slot, a->instance.aid, a->instance.aid_len,
                                                  a->instance.privileges, (a->instance.life_cycle & (uint8_t)~LCS_LOCKED) != LCS_INSTALLED, NULL, 0u,
                                                  NULL, 0u, false, 0u);
            place_close(install, &pl);
            if (sw != URDOS_SW_OK) {
                return urdos_pkg_give_up(install, status_of_sw(sw));
            }
        }
    }
    memset(&spec, 0, sizeof(spec));
    spec.module = a->instance.module;
    spec.module_len = a->instance.module_len;
    spec.aid = a->instance.aid;
    spec.aid_len = a->instance.aid_len;
    spec.sd = sd_index;
    memcpy(spec.privileges, a->instance.privileges, 3u);
    spec.life_cycle = a->instance.life_cycle;
    sw = urdos_ara_instance_make(&env, &spec, &a->instance.ara_index);
    if (sw != URDOS_SW_OK) {
        return urdos_pkg_give_up(install, status_of_sw(sw));
    }
    a->instance.made = true;
    a->instance.ara = true;
    a->ara_any = true;
    /* The room of 'C9' and 'EA' holds the processData strings from here on. */
    memset(&a->instance.u, 0, sizeof(a->instance.u));
    return URDOS_DER_GO;
}

/* The instance made: its domain PERSONALIZED, INSTALL's checks, the install, its life cycle state. */
static urdos_der_verdict instance_make(urdos_install *install)
{
    urdos_install_app *a = app_of(install);
    urdos_sd sd;
    uint8_t index = MNO_SD;
    instance_place pl;
    urdos_applet_install_request r;
    urdos_applet_install_result got;
    uint16_t made = 0u;
    bool selectable = (a->instance.life_cycle & (uint8_t)~LCS_LOCKED) != LCS_INSTALLED;
    urdos_sw sw;

    /* "the instance shall be associated to the MNO-SD by default"; "only ... to an SD in Life Cycle State PERSONALIZED". */
    if ((a->instance.sd_len != 0u && !urdos_sd_by_aid(install->fs, a->instance.sd, a->instance.sd_len, &index)) || !urdos_sd_read(install->fs, index, &sd) ||
        (a->instance.sd_len != 0u && sd.aid_len != a->instance.sd_len) || sd.life_cycle != URDOS_SD_PERSONALIZED) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (urdos_ara_is_load_file(a->instance.elf, a->instance.elf_len)) {
        return ara_make(install, index);
    }
    if (!place_open(install, &pl)) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    sw = urdos_sd_install_instance_checks(install->apps.card, install->fs, install->apps.slot, a->instance.aid, a->instance.aid_len,
                                          a->instance.privileges, selectable, a->instance.u.p.ea, a->instance.u.p.ea_len, a->instance.implicit,
                                          a->instance.implicit_count, a->instance.quota_given, a->instance.quota);
    if (sw != URDOS_SW_OK) {
        place_close(install, &pl);
        return urdos_pkg_give_up(install, status_of_sw(sw));
    }
    memset(&r, 0, sizeof(r));
    r.owner = install->apps.slot;
    r.load_file_aid = a->instance.elf;
    r.load_file_aid_len = a->instance.elf_len;
    r.module_aid = a->instance.module;
    r.module_aid_len = a->instance.module_len;
    r.instance_aid = a->instance.aid;
    r.instance_aid_len = a->instance.aid_len;
    r.privileges = a->instance.privileges;
    r.applet_params = a->instance.u.p.c9;
    r.applet_params_len = a->instance.u.p.c9_len;
    r.sd_aid = sd.aid;
    r.sd_aid_len = sd.aid_len;
    r.selectable = selectable;
    r.implicit = a->instance.implicit;
    r.implicit_count = a->instance.implicit_count;
    r.quota = a->instance.quota_given ? a->instance.quota : 0u;
    r.volatile_quota = a->instance.volatile_given ? a->instance.volatile_quota : 0u;
    r.system_params = a->instance.u.p.ea_len != 0u ? a->instance.u.p.ea : NULL;
    r.system_params_len = a->instance.u.p.ea_len;
    r.provider = a->instance.provider_len != 0u ? a->instance.provider : NULL;
    r.provider_len = a->instance.provider_len;
    got = urdos_applet_rt_install(install->apps.card, &r);
    if (got != URDOS_APPLET_INSTALL_OK || !urdos_applet_rt_installing_find(install->apps.card, a->instance.aid, a->instance.aid_len, &made)) {
        place_close(install, &pl);
        return urdos_pkg_give_up(install, got != URDOS_APPLET_INSTALL_OK ? status_of_install(got) : URDOS_PE_MEMORY_FAILURE);
    }
    /* "the lifeCycleState ... If no value is provided the default is SELECTABLE"; LOCKED keeps b1 to b7 for its unlocking. */
    if (a->instance.life_cycle != LCS_INSTALLED && a->instance.life_cycle != LCS_SELECTABLE &&
        !urdos_applet_rt_installing_life_cycle(install->apps.card, a->instance.aid, a->instance.aid_len, a->instance.life_cycle)) {
        place_close(install, &pl);
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    place_close(install, &pl);
    a->instance.made = true;
    a->instance.instance = made;
    /* The room of 'C9' and 'EA' holds the processData strings from here on. */
    memset(&a->instance.u, 0, sizeof(a->instance.u));
    return URDOS_DER_GO;
}

/* A processData string whole: given as it is to the instance's processData ("No decryption will be performed"). */
static urdos_der_verdict instance_process(urdos_install *install)
{
    urdos_install_app *a = app_of(install);
    instance_place pl;
    uint16_t out_len = 0u;
    uint16_t sw = 0u;
    uint8_t done;

    if (a->instance.ara) {
        /* A rule of the resident ARA's instance; a string it refuses gives bad-values as an applet's. */
        urdos_ara_env env = ara_env(install);
        urdos_sw got = urdos_ara_process_data(&env, a->instance.ara_index, a->instance.u.data, a->instance.data_len);

        a->instance.data_len = 0u;
        memset(a->instance.u.data, 0, sizeof(a->instance.u.data));
        if (got != URDOS_SW_OK) {
            return urdos_pkg_give_up(install, (got == URDOS_SW_EXEC_MEMORY_PROBLEM) ? URDOS_PE_MEMORY_FAILURE : URDOS_PE_BAD_VALUES);
        }
        a->instance.personalised = true;
        return URDOS_DER_GO;
    }
    if (!place_open(install, &pl)) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    done = urdos_applet_rt_process_data(install->apps.card, install->apps.slot, a->instance.instance, a->instance.u.data, a->instance.data_len, NULL, 0u,
                                        &out_len, &sw);
    place_close(install, &pl);
    a->instance.data_len = 0u;
    memset(a->instance.u.data, 0, sizeof(a->instance.u.data));
    if (done == URDOS_APPLET_PROCESS_NONE) {
        /* "If the application does not implement the processData method, the whole PE should be discarded". */
        if (!urdos_pkg_answer(install, URDOS_PE_FEATURE_NOT_SUPPORTED)) {
            return URDOS_DER_STOP;
        }
        a->passing = true;
        return URDOS_DER_GO;
    }
    if (done != URDOS_APPLET_PROCESS_DONE) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    /* The application refused the string ("Processing is solely up to the application itself"): bad-values. */
    if (sw != 0x9000u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    a->instance.personalised = true;
    return URDOS_DER_GO;
}

/* An AID member: 5 to 16 octets (GPCS v2.4 Table 11-42's AIDs). */
static bool aid_member(const urdos_der_event *event, uint8_t *out, uint8_t *len)
{
    if (event->kind != URDOS_DER_VALUE || event->size < AID_MIN || event->size > AID_MAX) {
        return false;
    }
    memcpy(out, event->data, event->size);
    *len = (uint8_t)event->size;
    return true;
}

/* A member of ApplicationInstance itself (depth 4). */
static urdos_der_verdict instance_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);
    bool unknown = false;
    uint8_t pos;
    uint32_t v = 0u;

    if (event->kind == URDOS_DER_LEAVE) {
        uint8_t was = a->instance.inner;

        a->instance.inner = NONE;
        /* processData ended: SEQUENCE (SIZE (1..MAX)), at least one string. */
        if (was == IN_PROCESS_DATA && !a->instance.personalised) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        /* The provider given after the instance was made goes into its registry entry. */
        if (was == IN_CONTROL_REFERENCE_TEMPLATE && a->instance.made && a->instance.provider_len != 0u) {
            instance_place pl;
            urdos_applet_record e;
            uint8_t k;
            bool written = false;

            if (!place_open(install, &pl)) {
                return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
            }
            for (k = 0u; k < URDOS_APPLET_INSTANCES_MAX; k++) {
                if (urdos_applet_rt_applet_at(install->apps.card, install->apps.slot, k, &e) && e.instance == a->instance.instance) {
                    memcpy(e.provider, a->instance.provider, a->instance.provider_len);
                    e.provider_len = a->instance.provider_len;
                    written = urdos_applet_rt_applet_write(install->apps.card, &e);
                    break;
                }
            }
            /* The space is detached whatever the write gave: no area of a returned frame stays attached. */
            place_close(install, &pl);
            if (!written) {
                return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
            }
        }
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_PIECE) {
        /* Only a processData string may be longer than a whole value, and it is inside processData (depth 5). */
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    pos = position_of(INSTANCE_ROWS, ROWS(INSTANCE_ROWS), a->instance.member, event->tag, &unknown);
    if (pos == NONE) {
        /* Clause 8.11: invalid-parameter "shall be used when the eUICC encounters an unknown tag inside a PE". */
        return urdos_pkg_give_up(install, unknown ? URDOS_PE_INVALID_PARAMETER : URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    a->instance.member = pos;
    a->instance.seen = (uint16_t)(a->instance.seen | (1u << pos));
    switch (pos) {
    case IN_APPLICATION_LOAD_PACKAGE_AID:
        return aid_member(event, a->instance.elf, &a->instance.elf_len) ? URDOS_DER_GO : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case IN_CLASS_AID:
        return aid_member(event, a->instance.module, &a->instance.module_len) ? URDOS_DER_GO : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case IN_INSTANCE_AID:
        return aid_member(event, a->instance.aid, &a->instance.aid_len) ? URDOS_DER_GO : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case IN_EXTRADITE_SECURITY_DOMAIN_AID:
        return aid_member(event, a->instance.sd, &a->instance.sd_len) ? URDOS_DER_GO : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case IN_APPLICATION_PRIVILEGES:
        /* "The coding ... shall follow the coding defined for Install for Install": one octet, or the three of Table 11-7 to 11-9. */
        if (event->kind != URDOS_DER_VALUE || (event->size != 1u && event->size != 3u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (event->size == 1u) {
            urdos_privileges_extend(URDOS_PRIV_KIND_APPLICATION, event->data[0], a->instance.privileges);
        } else {
            memcpy(a->instance.privileges, event->data, 3u);
        }
        return URDOS_DER_GO;
    case IN_LIFE_CYCLE_STATE:
        /* SIZE(1), Table 11-4: INSTALLED, or SELECTABLE with b4 to b7; b8 LOCKED over either. */
        v = (event->kind == URDOS_DER_VALUE && event->size == 1u) ? event->data[0] : 0u;
        if ((v & (uint32_t)~LCS_LOCKED) != LCS_INSTALLED && (v & LCS_SELECTABLE) != LCS_SELECTABLE) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        a->instance.life_cycle = (uint8_t)v;
        return URDOS_DER_GO;
    case IN_APPLICATION_SPECIFIC_PARAMETERS_C9:
        if (event->kind != URDOS_DER_VALUE || event->size > C9_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(a->instance.u.p.c9, event->data, event->size);
        a->instance.u.p.c9_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    case IN_APPLICATION_PARAMETERS:
    case IN_CONTROL_REFERENCE_TEMPLATE:
        /* The resident ARA has no place for toolkit or access parameters or a provider (tools/upp2prov.py agrees). */
        if (urdos_ara_is_load_file(a->instance.elf, a->instance.elf_len)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        a->instance.inner = pos;
        a->instance.inner_member = NONE;
        return URDOS_DER_GO;
    case IN_SYSTEM_SPECIFIC_PARAMETERS:
        a->instance.inner = pos;
        a->instance.inner_member = NONE;
        return URDOS_DER_GO;
    default: /* IN_PROCESS_DATA */
        a->instance.inner = pos;
        a->instance.inner_member = NONE;
        a->instance.data_len = 0u;
        /* "Each Applet Instance can be personalised": the instance is made before its first string reaches it. */
        return a->instance.made ? URDOS_DER_GO : instance_make(install);
    }
}

/* A quota of ApplicationSystemParameters, SIZE (2..4) as INSTALL's 'C7' and 'C8' (GPCS v2.4 Table 11-49). */
static bool quota_value(const urdos_der_event *event, uint32_t *value)
{
    uint32_t i;

    if (event->kind != URDOS_DER_VALUE || event->size < 2u || event->size > 4u) {
        return false;
    }
    *value = 0u;
    for (i = 0u; i < event->size; i++) {
        *value = (*value << 8) | event->data[i];
    }
    return true;
}

/* A member inside systemSpecificParameters, applicationParameters, processData or controlReferenceTemplate (depth 5). */
static urdos_der_verdict instance_inner(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);
    bool unknown = false;
    uint8_t pos;

    if (a->instance.inner == IN_PROCESS_DATA) {
        /* SEQUENCE OF OCTET STRING: each string whole, in pieces past a whole value's octets, at most a short command's. */
        if (event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u) || event->kind == URDOS_DER_ENTER || event->kind == URDOS_DER_LEAVE) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (event->length > sizeof(a->instance.u.data) || (event->kind == URDOS_DER_PIECE && event->at != a->instance.data_len) ||
            event->size > sizeof(a->instance.u.data) - a->instance.data_len) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(&a->instance.u.data[a->instance.data_len], event->data, event->size);
        a->instance.data_len = (uint16_t)(a->instance.data_len + event->size);
        return (event->kind == URDOS_DER_VALUE || event->last) ? instance_process(install) : URDOS_DER_GO;
    }
    if (event->kind != URDOS_DER_VALUE) {
        /* Nothing else in them is constructed but the contactless parameters of systemSpecificParameters, refused below. */
        if (a->instance.inner == IN_SYSTEM_SPECIFIC_PARAMETERS && event->kind == URDOS_DER_ENTER &&
            position_of(SYSTEM_ROWS, ROWS(SYSTEM_ROWS), a->instance.inner_member, event->tag, &unknown) == SYS_TS102226_ADDITIONAL_CONTACTLESS_PARAMETERS) {
            return urdos_pkg_answer(install, URDOS_PE_FEATURE_NOT_SUPPORTED) ? URDOS_DER_SKIP : URDOS_DER_STOP;
        }
        return urdos_pkg_give_up(install, event->kind == URDOS_DER_PIECE ? URDOS_PE_BAD_VALUES : URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    switch (a->instance.inner) {
    case IN_SYSTEM_SPECIFIC_PARAMETERS:
        pos = position_of(SYSTEM_ROWS, ROWS(SYSTEM_ROWS), a->instance.inner_member, event->tag, &unknown);
        break;
    case IN_APPLICATION_PARAMETERS:
        pos = position_of(UICC_ROWS, ROWS(UICC_ROWS), a->instance.inner_member, event->tag, &unknown);
        break;
    default:
        pos = position_of(CRT_ROWS, ROWS(CRT_ROWS), a->instance.inner_member, event->tag, &unknown);
        break;
    }
    if (pos == NONE) {
        return urdos_pkg_give_up(install, unknown ? URDOS_PE_INVALID_PARAMETER : URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    a->instance.inner_member = pos;
    if (a->instance.inner == IN_APPLICATION_PARAMETERS) {
        /* The 'EA' value INSTALL [for install] takes (TS 102 226 v19 clause 8.2.1.3.2.1): each member with one octet of length. */
        uint16_t n = a->instance.u.p.ea_len;

        if (event->size > 0xFFu || (size_t)n + 2u + event->size > sizeof(a->instance.u.p.ea)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        a->instance.u.p.ea[n] = EA_TAGS[pos];
        a->instance.u.p.ea[n + 1u] = (uint8_t)event->size;
        memcpy(&a->instance.u.p.ea[n + 2u], event->data, event->size);
        a->instance.u.p.ea_len = (uint16_t)(n + 2u + event->size);
        return URDOS_DER_GO;
    }
    if (a->instance.inner == IN_CONTROL_REFERENCE_TEMPLATE) {
        /* '5F20', the Application Provider Identifier: "stored in the GlobalPlatform Registry" (GPCS v2.4 Table 11-49). */
        if (event->size == 0u || event->size > PROVIDER_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(a->instance.provider, event->data, event->size);
        a->instance.provider_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    }
    switch (pos) {
    case SYS_VOLATILE_MEMORY_QUOTA_C7:
        return quota_value(event, &a->instance.volatile_quota) && (a->instance.volatile_given = true) ? URDOS_DER_GO
                                                                                                        : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case SYS_NON_VOLATILE_MEMORY_QUOTA_C8:
        return quota_value(event, &a->instance.quota) && (a->instance.quota_given = true) ? URDOS_DER_GO
                                                                                            : urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    case SYS_IMPLICIT_SELECTION_PARAMETER:
        /* 'CF' as INSTALL takes it: one octet each, at most four (urdos/applet_rt.h URDOS_APPLET_IMPLICIT_MAX). */
        if (event->size == 0u || event->size > sizeof(a->instance.implicit)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(a->instance.implicit, event->data, event->size);
        a->instance.implicit_count = (uint8_t)event->size;
        return URDOS_DER_GO;
    case SYS_TS102226_SIMFILE_ACCESS_TOOLKIT_PARAMETER:
        /* 'CA': read over for an applet, as INSTALL [for install] reads it over (core/src/sd_install.c parameters_read). */
        return URDOS_DER_GO;
    default:
        /*
         * 'CB' (the Global Service parameters: INSTALL answers '6A80', CIC v2.1 clause 5.8.4.5), the reserved memories 'D7'
         * and 'D8', the contactless and cumulative granted memories of GP Amendment C: not built on this card. Where the
         * installation goes on, the member is read over.
         */
        return urdos_pkg_answer(install, URDOS_PE_FEATURE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
}

/* An event inside instanceList (depth 3 and below). */
static urdos_der_verdict instance_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);

    if (a->passing) {
        return URDOS_DER_GO;
    }

    if (event->depth == 3u) {
        if (event->kind == URDOS_DER_ENTER && event->tag == URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u)) {
            memset(&a->instance, 0, sizeof(a->instance));
            a->instance.member = NONE;
            a->instance.inner = NONE;
            a->instance.inner_member = NONE;
            a->instance.life_cycle = LCS_SELECTABLE;
            return URDOS_DER_GO;
        }
        if (event->kind == URDOS_DER_LEAVE) {
            /* Every mandatory member there: the three AIDs, the privileges and 'C9'. */
            uint8_t p;

            for (p = 0u; p < ROWS(INSTANCE_ROWS); p++) {
                if (!INSTANCE_ROWS[p].optional && (a->instance.seen & (1u << p)) == 0u) {
                    return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
                }
            }
            if (!a->instance.made && instance_make(install) != URDOS_DER_GO) {
                return URDOS_DER_STOP;
            }
            memset(&a->instance, 0, sizeof(a->instance));
            return URDOS_DER_GO;
        }
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (event->depth == 4u) {
        return instance_member(install, event);
    }
    if (event->depth == 5u && a->instance.inner != NONE) {
        return instance_inner(install, event);
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
}

/*
 * What an installation without an applet runtime reads of a PE-Application before it knows the instance is
 * the resident ARA's: the instanceList, an ApplicationInstance, and its first member, the load file's AID.
 * A load block goes on to load_member (the ARA's own is bad-values, any other runtime-not-supported).
 */
static bool runtime_free(urdos_install_app *a, const urdos_der_event *event)
{
    if (event->depth == 2u) {
        return event->kind == URDOS_DER_LEAVE ||
               (URDOS_DER_FORM(event->tag) == URDOS_DER_CONTEXT_CONSTRUCTED &&
                (URDOS_DER_NUMBER(event->tag) == APP_LOAD_BLOCK || URDOS_DER_NUMBER(event->tag) == APP_INSTANCE_LIST));
    }
    if (a->last == APP_LOAD_BLOCK) {
        return true;
    }
    if (event->depth == 3u) {
        return event->kind == URDOS_DER_ENTER && event->tag == URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u);
    }
    if (event->depth == 4u && event->kind == URDOS_DER_VALUE && event->tag == TAG_AID && a->instance.seen == 0u &&
        urdos_ara_is_load_file(event->data, event->size)) {
        a->ara_now = true;
        return true;
    }
    return false;
}

urdos_der_verdict urdos_pkg_app_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_app *a = app_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (event->depth == 3u && a->last == APP_INSTANCE_LIST) {
        a->ara_now = a->ara_now && event->kind == URDOS_DER_LEAVE;
    }
    if (a->no_runtime && !a->ara_now && !runtime_free(a, event)) {
        return urdos_pkg_answer(install, URDOS_PE_RUNTIME_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    if (event->depth == 2u) {
        if (event->kind == URDOS_DER_LEAVE) {
            return (a->last == APP_LOAD_BLOCK) ? load_block_ends(install) : URDOS_DER_GO;
        }
        if (URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT_CONSTRUCTED || (number != APP_LOAD_BLOCK && number != APP_INSTANCE_LIST)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
        if (a->last != 0u && number <= a->last) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        a->last = (uint8_t)number;
        if (number == APP_INSTANCE_LIST) {
            /* A315: each ApplicationInstance installed (instance_event). */
            memset(&a->instance, 0, sizeof(a->instance));
            a->passing = false;
            return URDOS_DER_GO;
        }
        a->seen = 0u;
        a->member = LB_NONE;
        return URDOS_DER_GO;
    }
    if (event->depth == 3u && a->last == APP_LOAD_BLOCK) {
        return load_member(install, event);
    }
    if (event->depth >= 3u && a->last == APP_INSTANCE_LIST) {
        return instance_event(install, event);
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
}

urdos_der_verdict urdos_pkg_app_ends(urdos_install *install)
{
    /* An element without a runtime that made no instance of the resident ARA: runtime-not-supported (clause 8.11). */
    bool lacking = install->app.no_runtime && !install->app.ara_any;

    urdos_pkg_app_begin(install);
    if (lacking) {
        return urdos_pkg_answer(install, URDOS_PE_RUNTIME_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    return URDOS_DER_GO;
}
