/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * urdos/applet_rt.h: the seam between UrdOS and its applet runtime.
 *
 * Everything UrdOS outside the runtime asks of it is declared here, and nothing else of the runtime is reached from
 * outside its own files. A build has exactly one implementation behind this header: the applet runtime (meson option
 * applet_runtime, on by default), or a stub (the option off) that holds no applet and no load file and answers every
 * load and install with a refusal (core/src/applet_rt_none.c). URDOS_APPLET_RUNTIME says which one is built.
 *
 * The words used: a load file is what LOAD brings, kept in its owner's package area and linked there; an applet is an
 * instance made from one of its modules; an owner is a profile's slot or URDOS_AREA_ISDA. The runtime keeps its load
 * files and instances in the owner's areas of the platform (urdos/platform.h), so a power cut is the store's to survive.
 *
 * What the runtime may call of UrdOS is the table URDOS_APPLET_RT_CALLS at the end, grouped by the header that declares
 * each function: the store and its areas, the file system, the security domains, the toolkit, the card's random numbers
 * and the crypto library. A build of the runtime holds every name of it to a declaration (its side of this header), and
 * tools/applet_rt_seam.py holds the runtime's files to the table.
 */
#ifndef URDOS_APPLET_RT_H
#define URDOS_APPLET_RT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fault_count.h"
#include "urdos/fs.h"
#include "urdos/platform.h"
#include "urdos/tx.h"

#ifndef URDOS_APPLET_RUNTIME
#define URDOS_APPLET_RUNTIME 1
#endif

struct urdos_card;
struct urdos_command;
struct urdos_response;
struct urdos_selection;

/* The card's applet runtime: its memory and state, given by the port (urdos_card_set_applet_rt). Opaque here. */
typedef struct urdos_applet_rt urdos_applet_rt;

/* ---- sizes ---- */

#define URDOS_APPLET_AID_MIN 5u
#define URDOS_APPLET_AID_MAX 16u
/* Applet instances an owner keeps: the most a walk of urdos_applet_rt_applet_at looks at. */
#define URDOS_APPLET_INSTANCES_MAX 8u
/* Implicit selection values, system parameters and provider identifier an instance's record keeps. */
#define URDOS_APPLET_IMPLICIT_MAX 4u
#define URDOS_APPLET_SYSTEM_PARAMS_MAX 240u
#define URDOS_APPLET_PROVIDER_MAX 16u
/* Load files an owner keeps, and modules each one has at most. */
#define URDOS_LOAD_FILES_MAX 8u
#define URDOS_LOAD_FILE_MODULES_MAX 16u
/* The room of a package area the runtime is made with, in units, and the octets of one load file at most. */
#define URDOS_LOAD_FILE_AREA_ROOM 128u
#define URDOS_LOAD_FILE_OCTETS_MAX 65535u
/* Instances one deletion takes. */
#define URDOS_APPLET_DELETE_INSTANCES_MAX 16u
/* A table's entries for one area in the port's place: the largest room an area of the place can be opened with. */
#define URDOS_APPLET_RT_UNITS 256u

/* An application's life cycle as card content management keeps it: LOCKED is b8 over the state below it. */
#define URDOS_APPLET_INSTALLED 0x03u
#define URDOS_APPLET_SELECTABLE 0x07u
#define URDOS_APPLET_LOCKED 0x80u
/* A load file's life cycle. */
#define URDOS_LOAD_FILE_LOADED 0x01u

/* ---- the records card content management reads and changes ---- */

/* An applet instance's registry entry. */
typedef struct urdos_applet_record {
    uint16_t owner;
    uint16_t instance;               /* the runtime's number of it, never 0 */
    uint8_t aid_len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t load_file_aid_len;
    uint8_t load_file_aid[URDOS_APPLET_AID_MAX];
    uint8_t module_aid_len;
    uint8_t module_aid[URDOS_APPLET_AID_MAX];
    uint8_t sd_aid_len;
    uint8_t sd_aid[URDOS_APPLET_AID_MAX];
    uint8_t life_cycle;              /* URDOS_APPLET_INSTALLED, URDOS_APPLET_SELECTABLE, with URDOS_APPLET_LOCKED */
    uint8_t privileges[3];
    uint8_t implicit_count;
    uint8_t implicit[URDOS_APPLET_IMPLICIT_MAX];
    bool personalizable;             /* the applet takes STORE DATA forwarded by its domain */
    uint32_t quota;
    uint32_t volatile_quota;
    uint16_t system_len;
    uint8_t system[URDOS_APPLET_SYSTEM_PARAMS_MAX];
    uint8_t provider_len;
    uint8_t provider[URDOS_APPLET_PROVIDER_MAX];
} urdos_applet_record;

/* A load file's registry entry. */
typedef struct urdos_load_file_record {
    uint16_t id;        /* the runtime's number of it, never 0 */
    uint8_t place;      /* its entry, 0 to URDOS_LOAD_FILES_MAX - 1 */
    uint8_t life_cycle; /* URDOS_LOAD_FILE_LOADED */
    uint8_t aid_len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t major;      /* its version */
    uint8_t minor;
    uint8_t sd_aid_len; /* the security domain it is associated with */
    uint8_t sd_aid[URDOS_APPLET_AID_MAX];
    uint8_t modules;    /* its Executable Modules, at most URDOS_LOAD_FILE_MODULES_MAX */
    uint32_t at;        /* its linked image, from this coordinate of the package area */
    uint32_t size;      /* its octets; the module list follows them */
    uint16_t modules_len;
} urdos_load_file_record;

/* What the runtime reads of a linked load file for a listing (the image tool). */
typedef struct {
    uint8_t aid_len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t major;
    uint8_t minor;
    bool platform;           /* linked for the ISD-A, else for a profile */
    uint16_t applets;        /* applet classes it declares */
    uint16_t methods;
    uint16_t pool_entries;   /* entries of its table of references */
} urdos_load_file_about;

/* ---- the registry of load files in an owner's package area ---- */

typedef enum {
    URDOS_LOAD_FILE_OK = 0,
    URDOS_LOAD_FILE_ERR_STATE,     /* no transaction open, the area not open, or not a package area */
    URDOS_LOAD_FILE_ERR_PARAMETER, /* an associated domain's AID of no length the card takes */
    URDOS_LOAD_FILE_ERR_FORMAT,    /* the registry does not read */
    URDOS_LOAD_FILE_ERR_FULL,      /* no free entry, or no room in the area or the platform: nothing changed */
    URDOS_LOAD_FILE_ERR_LINK,      /* the load file was refused (urdos_load_link_error says why): nothing changed */
    URDOS_LOAD_FILE_ERR_LIMIT,     /* more modules than URDOS_LOAD_FILE_MODULES_MAX: nothing changed */
    URDOS_LOAD_FILE_ERR_STORAGE    /* the storage refused a write: the transaction is doomed */
} urdos_load_file_status;

/* Whether the registry of an open package area reads whole. */
bool urdos_applet_rt_load_files_sound(const urdos_area *area);
/* The entry at `place`; false when it is free or does not read. */
bool urdos_applet_rt_load_file_at(const urdos_area *area, uint8_t place, urdos_load_file_record *out);
/* The AID of module `n` of a load file read by urdos_applet_rt_load_file_at; false past its modules. */
bool urdos_applet_rt_load_file_module(const urdos_area *area, const urdos_load_file_record *entry, uint8_t n, uint8_t *aid, uint8_t *aid_len);
/* The load files of the area: their count, or -1 when the registry does not read. */
int urdos_applet_rt_load_file_count(const urdos_area *area);
/* What a listing shows of the load file of `entry`; false when its image does not read. */
bool urdos_applet_rt_load_file_about(const urdos_area *area, const urdos_load_file_record *entry, urdos_load_file_about *out);
/* Room above the linked images for `size` octets of a load file coming in blocks, at *at, inside the transaction. */
urdos_load_file_status urdos_applet_rt_load_file_keep(urdos_area *area, uint32_t size, uint32_t *at);
/* What urdos_applet_rt_load_file_keep kept above the images given back, inside the transaction. */
urdos_load_file_status urdos_applet_rt_load_file_trim(urdos_area *area);
/* The entry at `place` removed (a load file no instance and no object is left of), inside the transaction. */
urdos_load_file_status urdos_applet_rt_load_file_remove(urdos_area *area, uint8_t place);
/* The entry at `place` associated with another domain, inside the transaction. */
urdos_load_file_status urdos_applet_rt_load_file_associate(urdos_area *area, uint8_t place, const uint8_t *sd_aid, uint8_t sd_aid_len);
/*
 * The owner's package area for reading its registry: the one `platform` holds open for the card when it is, else opened
 * here on `look` and `table` (*opened says so; the caller closes it). NULL for an owner without one.
 */
urdos_area *urdos_applet_rt_load_file_area(urdos_platform *platform, uint16_t owner, urdos_area *look, uint16_t *table, uint16_t entries,
                                           bool *opened);
/*
 * Which load files of the card's open package area `area` import the one at `place`: bit p for the one at place p, and
 * URDOS_LOAD_FILE_IMPORTER_UNPLACED for one whose entry does not read. False when the load files do not read together.
 */
#define URDOS_LOAD_FILE_IMPORTER_UNPLACED 0x8000u
bool urdos_applet_rt_load_file_importers(struct urdos_card *card, const urdos_area *area, uint8_t place, uint16_t *importers);

/* ---- linking a load file ---- */

/* Why the runtime refused a load file. */
typedef enum {
    URDOS_LINK_OK = 0,
    URDOS_LINK_FORMAT,          /* the load file does not read as one */
    URDOS_LINK_IMPORT_UNKNOWN,  /* it needs a load file or a library the card does not have */
    URDOS_LINK_IMPORT_VERSION,  /* it needs a version of one that the card's does not satisfy */
    URDOS_LINK_DUPLICATE,       /* it, or an applet AID of it, is already on the card */
    URDOS_LINK_NOT_BUILT,       /* it calls a function of the resident API the card does not have */
    URDOS_LINK_STORE,           /* no room for its image, or the storage refused a write */
    URDOS_LINK_LIMIT,           /* past a bound of the runtime */
    URDOS_LINK_FAULT,           /* the load-time check detected a fault (counted): not a refusal */
    URDOS_LINK_REFUSED          /* any other rule of the format it breaks */
} urdos_link_reason;

typedef struct {
    urdos_link_reason reason;
    uint16_t detail;  /* the runtime's own code of the refusal, for a report */
    uint16_t index;   /* the item concerned */
} urdos_load_link_error;

/* How a load whose blocks are kept in the package area ends. */
typedef enum {
    URDOS_LOADED = 0,
    URDOS_LOADED_HASH,      /* the Load File Data Block Hash given is not the one of the octets */
    URDOS_LOADED_AID,       /* the load file is not the one the load named */
    URDOS_LOADED_FORMAT,    /* the load file does not read as one */
    URDOS_LOADED_LINK,      /* the runtime refused it (the link error says why) */
    URDOS_LOADED_FULL,      /* no free entry, no room in the area, no heap for its static data */
    URDOS_LOADED_LIMIT,     /* more modules than the registry keeps */
    URDOS_LOADED_REGISTRY,  /* the registry does not read */
    URDOS_LOADED_STATICS,   /* its static data could not be made: the transaction is doomed */
    URDOS_LOADED_STORAGE,   /* the storage refused a write: the transaction is doomed */
    URDOS_LOADED_FAULT      /* the load-time check detected a fault: counted, the command's transaction aborted */
} urdos_loaded;

/*
 * The runtime's own form of its load-time check of one method, which a test gives to reach the fault: its two parameters
 * are types of the runtime, opaque here (its view of the code and a method), so the compiler holds the test's function
 * to the runtime's form without UrdOS naming either.
 */
struct urdos_applet_rt_code;
struct urdos_applet_rt_method;
typedef uint32_t urdos_load_check(const struct urdos_applet_rt_code *code, struct urdos_applet_rt_method method);

/* Where a load file kept in a package area is linked to, and with what. */
typedef struct urdos_load_target {
    urdos_area *package;              /* the owner's package area, open, the load file kept in it */
    urdos_area *(*heap)(void *ctx);   /* the owner's heap, open, made when it has none; NULL when it cannot be */
    void *heap_ctx;
    urdos_applet_rt *rt;              /* the card's runtime */
    bool (*built)(void *ctx, uint16_t api_row);
    void *built_ctx;
    /* The runtime's own form of its load-time check, given by a test to reach the fault; NULL: the runtime's. */
    urdos_load_check *check;
    /* The length of the hash handed to urdos_load_link, 32 (or 0), 48 or 64. */
    uint8_t hash_len;
    /* Whether an applet AID of the load file is already on the card; NULL: not asked. */
    bool (*applet_taken)(void *ctx, const uint8_t *aid, uint8_t aid_len);
    void *applet_taken_ctx;
} urdos_load_target;

/*
 * The load file of `size` octets kept at `at` of the package area read, held to `aid`, linked into the registry
 * associated with `sd_aid`, its static data made in the owner's heap, and everything above the images given back. On
 * anything but URDOS_LOADED, URDOS_LOADED_STATICS, URDOS_LOADED_STORAGE and URDOS_LOADED_FAULT the area is as it was
 * before the load file was kept. Inside the transaction.
 */
urdos_loaded urdos_applet_rt_load_file_link(const urdos_load_target *target, uint32_t at, uint32_t size, const uint8_t *aid, uint8_t aid_len,
                                            const uint8_t *sd_aid, uint8_t sd_aid_len, urdos_load_file_record *entry,
                                            urdos_load_link_error *link_error);
/* Which rows of the resident API the card has: the runtime's own answer, and one that takes every row (the image tool). */
bool urdos_applet_rt_api_built(void *ctx, uint16_t api_row);
bool urdos_applet_rt_api_every(void *ctx, uint16_t api_row);
/* The version of a resident library by its AID; false for one the card does not have. */
bool urdos_applet_rt_library_version(const uint8_t *aid, uint8_t aid_len, uint8_t *major, uint8_t *minor);
/*
 * The image tool: a load file of `len` octets linked into the registry of the open package area `area`, inside the
 * platform's transaction, every row of the resident API taken as built. On URDOS_LOAD_FILE_ERR_LINK `why` holds the
 * reason as text.
 */
urdos_load_file_status urdos_applet_rt_image_add(urdos_area *area, const uint8_t *octets, uint32_t len, const uint8_t *sd_aid, uint8_t sd_aid_len,
                                                 urdos_load_file_record *entry, char *why, size_t why_room);

/* ---- applet instances ---- */

typedef enum {
    URDOS_APPLET_INSTALL_OK = 0,        /* the instance is made and registered */
    URDOS_APPLET_INSTALL_NOT_BUILT,     /* the runtime cannot make instances (yet) */
    URDOS_APPLET_INSTALL_UNKNOWN_MODULE,/* no module of that AID in the load file */
    URDOS_APPLET_INSTALL_AID_IN_USE,    /* the instance AID is already on the card for this owner */
    URDOS_APPLET_INSTALL_REFUSED,       /* the applet refused to be made, or did not register */
    URDOS_APPLET_INSTALL_FULL,          /* no room for the instance, its objects or its record */
    URDOS_APPLET_INSTALL_FAULT,         /* a countermeasure detected a fault (counted) */
    URDOS_APPLET_INSTALL_BAD_PARAMETERS,/* the toolkit refused the instance's toolkit parameters */
    URDOS_APPLET_INSTALL_STORAGE,       /* the storage refused a write: the transaction is doomed */
    URDOS_APPLET_INSTALL_UNSUPPORTED    /* the stub: the card has no applet runtime */
} urdos_applet_install_result;

/* What INSTALL [for install] hands the runtime; INSTALL has checked every member before the call. */
typedef struct {
    uint16_t owner;
    const uint8_t *load_file_aid;
    uint8_t load_file_aid_len;
    const uint8_t *module_aid;
    uint8_t module_aid_len;
    const uint8_t *instance_aid;
    uint8_t instance_aid_len;
    const uint8_t *privileges;       /* three octets */
    const uint8_t *applet_params;    /* the 'C9' value */
    uint8_t applet_params_len;
    const uint8_t *sd_aid;           /* the associated domain */
    uint8_t sd_aid_len;
    bool selectable;                 /* SELECTABLE, else INSTALLED */
    const uint8_t *implicit;         /* the 'CF' values, 0 to URDOS_APPLET_IMPLICIT_MAX */
    uint8_t implicit_count;
    uint32_t quota;                  /* 'C8', 0 for none */
    uint32_t volatile_quota;         /* 'C7', 0 for none */
    const uint8_t *system_params;    /* the 'EA' value whole */
    uint16_t system_params_len;
    const uint8_t *provider;         /* the Application Provider Identifier */
    uint8_t provider_len;            /* 0 to URDOS_APPLET_PROVIDER_MAX */
    bool upgrade;                    /* the installation of an ELF upgrade's restore */
} urdos_applet_install_request;

urdos_applet_install_result urdos_applet_rt_install(struct urdos_card *card, const urdos_applet_install_request *request);
/* The entry at `index` (0 to URDOS_APPLET_INSTANCES_MAX - 1) of the owner's instances; false for a free place or none. */
bool urdos_applet_rt_applet_at(struct urdos_card *card, uint16_t owner, uint8_t index, urdos_applet_record *out);
/*
 * The entry of `entry->instance` written as it is now (its life cycle, privileges, associated domain, implicit
 * selection), inside the transaction. False for no such instance, or a refusal of the storage (the transaction is doomed).
 */
bool urdos_applet_rt_applet_write(struct urdos_card *card, const urdos_applet_record *entry);
/* The number of an instance's installation, 1 up in its owner's space; 0 for none. */
uint16_t urdos_applet_rt_applet_sequence(struct urdos_card *card, uint16_t owner, uint16_t instance);
/* Whether the instance is selected on a logical channel other than `channel` (0xFF: any), running, or suspended. */
bool urdos_applet_rt_applet_active(struct urdos_card *card, uint16_t owner, uint16_t instance, uint8_t channel);
/* Whether an instance of any owner is active: selected on a channel, or running. */
bool urdos_applet_rt_instance_active(const struct urdos_card *card, uint16_t instance);
/*
 * Whether the instance is selected on a logical channel, or running, and cannot be selected on two at once. False for no
 * such instance.
 */
bool urdos_applet_rt_selection_restricted(struct urdos_card *card, uint16_t owner, uint16_t instance);

/* How a deletion of instances or of a load file ends. */
typedef enum {
    URDOS_APPLET_DELETE_OK = 0,
    URDOS_APPLET_DELETE_ACTIVE,      /* an instance being deleted is active on the card */
    URDOS_APPLET_DELETE_REFERENCED,  /* an object being deleted is referenced from one that stays */
    URDOS_APPLET_DELETE_STATIC,      /* ... from the static data of a load file that stays */
    URDOS_APPLET_DELETE_REACHABLE,   /* an object of the load file stays reachable */
    URDOS_APPLET_DELETE_DEPENDENT,   /* another load file imports this one */
    URDOS_APPLET_DELETE_BUSY,        /* an applet runs or is suspended */
    URDOS_APPLET_DELETE_UNMAPPED,    /* references in volatile memory cannot be read */
    URDOS_APPLET_DELETE_PARAMETER,   /* no such heap, load file, or too many instances */
    URDOS_APPLET_DELETE_DAMAGED,     /* the heap does not read: nothing is deleted */
    URDOS_APPLET_DELETE_STORAGE      /* a write was refused: the transaction is doomed */
} urdos_applet_delete_status;

/*
 * Instances deleted, their objects and then their entries, inside the transaction; `with_load_file` names the load file
 * deleted with them (its place in the owner's package area, URDOS_APPLET_NO_LOAD_FILE for none). *uninstalled says
 * whether an applet's own uninstall code ran (on a refusal the caller aborts the transaction). The quiet form runs no
 * applet code (the deletion of an ELF upgrade).
 */
#define URDOS_APPLET_NO_LOAD_FILE 0xFFu
urdos_applet_delete_status urdos_applet_rt_applet_delete(struct urdos_card *card, uint16_t owner, const uint16_t *instances, uint8_t count,
                                                         uint8_t with_load_file, bool *uninstalled);
urdos_applet_delete_status urdos_applet_rt_applet_delete_quiet(struct urdos_card *card, uint16_t owner, const uint16_t *instances, uint8_t count,
                                                               uint8_t with_load_file, bool *uninstalled);
/*
 * The load file at `place` of `area`, no instance left of it, deleted with its static data in `heap` (the owner's, open)
 * and what nothing else reaches, inside the transaction.
 */
urdos_applet_delete_status urdos_applet_rt_load_file_delete(struct urdos_card *card, uint16_t owner, urdos_area *heap, urdos_area *area,
                                                            uint8_t place);

/*
 * A STORE DATA command whole given to the instance's personalization: DONE with *sw the answer and response data in
 * `out`; NONE when the applet takes no personalization; FAULT for no such instance, a fault or a length past the room.
 */
#define URDOS_APPLET_PROCESS_DONE 0u
#define URDOS_APPLET_PROCESS_NONE 1u
#define URDOS_APPLET_PROCESS_FAULT 2u
uint8_t urdos_applet_rt_process_data(struct urdos_card *card, uint16_t owner, uint16_t instance, const uint8_t *command, uint16_t len, uint8_t *out,
                                     uint16_t out_room, uint16_t *out_len, uint16_t *sw);

/* ---- the ELF upgrade's sessions ---- */

/* The upgrade events an instance takes, and what it did with one. */
#define URDOS_APPLET_UPGRADE_SAVE 0u
#define URDOS_APPLET_UPGRADE_CLEANUP 1u
#define URDOS_APPLET_UPGRADE_RESTORE 2u
#define URDOS_APPLET_UPGRADE_CONSOLIDATE 3u
#define URDOS_APPLET_UPGRADE_DONE 0u          /* it took the event */
#define URDOS_APPLET_UPGRADE_NOT_LISTENING 1u /* it takes no upgrade events */
#define URDOS_APPLET_UPGRADE_THREW 2u         /* it failed */
#define URDOS_APPLET_UPGRADE_FAULT 3u         /* no such instance, or a fault */
/* The load file id of the resident upgrade library: a saved object of its classes is no custom object. */
#define URDOS_APPLET_UPGRADE_LIBRARY 0xFF0Du
/*
 * One upgrade event given to an instance as the currently selected applet; for SAVE *returned is the root of what it
 * saved and *returned_package the load file id of that object's class; for RESTORE `arg` is the root saved before.
 */
uint8_t urdos_applet_rt_upgrade_event(struct urdos_card *card, uint16_t owner, uint16_t instance, uint8_t event, uint16_t arg,
                                      uint16_t *returned, uint16_t *returned_package);
/*
 * What a session does to the saved data, the objects its roots reach in the heap of `owner`, inside the transaction:
 * MAPPED_RESET clears the mapped objects among them; CUSTOM finds one of the classes of `packages`; PARK keeps those of
 * `packages` for the session; GIVE hands the parked ones of `to_package` to `to_instance`; COLLECT runs the deletion of
 * unreachable objects of the owner's heap, the saved roots kept. OK, CUSTOM_FOUND or FAULT (the caller dooms the
 * transaction).
 */
#define URDOS_APPLET_SAVED_MAPPED_RESET 0u
#define URDOS_APPLET_SAVED_CUSTOM 1u
#define URDOS_APPLET_SAVED_PARK 2u
#define URDOS_APPLET_SAVED_GIVE 3u
#define URDOS_APPLET_SAVED_COLLECT 4u
#define URDOS_APPLET_SAVED_OK 0u
#define URDOS_APPLET_SAVED_CUSTOM_FOUND 1u
#define URDOS_APPLET_SAVED_FAULT 2u
uint8_t urdos_applet_rt_saved(struct urdos_card *card, uint16_t owner, uint8_t op, const uint16_t *roots, uint8_t count, const uint16_t *packages,
                              uint8_t npackages, uint16_t to_package, uint16_t to_instance);
/* The volatile memory the runtime can still give an instance, in octets; 0 without a runtime. */
uint32_t urdos_applet_rt_volatile_available(struct urdos_card *card);

/* ---- a profile's applications during its download ---- */

/*
 * The heap and package area of the profile `owner` being installed attached as a third space, both open on the caller's
 * tables, for an instance's installation and personalization inside the download's command; detached before the caller's
 * areas close. False: no runtime, the owner is the ISD-A or the enabled profile.
 */
bool urdos_applet_rt_installing_attach(struct urdos_card *card, uint16_t owner, urdos_area *package, urdos_area *heap);
void urdos_applet_rt_installing_detach(struct urdos_card *card);
/* The instance `aid` of the space being installed: its id into `*instance`; false for none. */
bool urdos_applet_rt_installing_find(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint16_t *instance);
/* The life cycle of the instance `aid` of the space being installed set; false for none or a refusal of the storage. */
bool urdos_applet_rt_installing_life_cycle(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, uint8_t life_cycle);

/* ---- the card's life ---- */

/* The response of the card to a detected fault (its count, the termination at the limit), called at the detection. */
typedef void urdos_applet_rt_on_fault(void *ctx, uint8_t source);

/* Whether this build has the applet runtime (the stub answers false). */
bool urdos_applet_rt_built(void);
/* The port's runtime in static memory: NULL from the stub. `every_api` links every row of the resident API as built. */
urdos_applet_rt *urdos_applet_rt_port(bool every_api);
/*
 * A runtime for a test, `which` of four in static memory, made new: `runtime` false gives the fault latch alone,
 * `units` the entries of each area's table (at most URDOS_APPLET_RT_UNITS), `built` the rows of the resident API a load
 * links against (NULL: the runtime's own), `extras` the file views and the toolkit side. NULL from the stub.
 */
urdos_applet_rt *urdos_applet_rt_for_test(uint8_t which, bool runtime, uint16_t units, bool (*built)(void *ctx, uint16_t api_row), void *built_ctx,
                                          bool extras);
/* The rows of the resident API the runtime's loads link against from now on (NULL: its own). */
void urdos_applet_rt_set_built(urdos_applet_rt *rt, bool (*built)(void *ctx, uint16_t api_row), void *built_ctx);
/* The runtime given to the card (after its platform): its areas closed, opened as the card's, its state at a reset. */
void urdos_applet_rt_attach(struct urdos_card *card, urdos_applet_rt_on_fault *on_fault);
/* The runtime the card had let go before another is given (its toolkit side unbound). */
void urdos_applet_rt_detach(struct urdos_card *card);
/* The areas the runtime runs from opened as the platform holds them now (a start, a change of the enabled profile). */
void urdos_applet_rt_areas(struct urdos_card *card);
/* The card's owner's area of `kind` the runtime holds open for `owner`, else NULL. */
urdos_area *urdos_applet_rt_area(const struct urdos_card *card, uint16_t owner, urdos_area_kind kind);
/* A card reset: the fault latch open again, volatile state cleared, every applet deselected. */
void urdos_applet_rt_reset(struct urdos_card *card, urdos_applet_rt_on_fault *on_fault);
/* The runtime's memory wiped (the card terminates): it runs nothing again. */
void urdos_applet_rt_wipe(struct urdos_card *card);
/* A command begins: nothing an earlier command held for an applet's file access is held now. */
void urdos_applet_rt_command_begins(struct urdos_card *card);
/* A fault detected outside the runtime: its latch locked (true), or none (false: the caller counts the fault itself). */
bool urdos_applet_rt_fault(struct urdos_card *card, uint8_t source);
/* Whether the place has a runtime that runs applets (a place of a fault latch alone, or none: false). */
bool urdos_applet_rt_runs(const urdos_applet_rt *rt);
/* Whether the runtime's fault latch is locked (no runtime: false). */
bool urdos_applet_rt_locked(const urdos_applet_rt *rt);

/* ---- the card's fault count (two items of the platform, urdos/platform.h; its constants in urdos/fault_count.h) ---- */

/* The fault counted in the store: the open transaction aborted first, then the count written in one of its own. */
bool urdos_applet_rt_fault_record(urdos_platform *platform, urdos_tx *tx, uint8_t source);
/* The count and the last source the store holds; false when none is recorded or the item does not read. */
bool urdos_applet_rt_fault_count(const urdos_platform *platform, uint16_t *count, uint8_t *source);
/* The count at which the card terminates. */
uint16_t urdos_applet_rt_fault_limit(const urdos_platform *platform);

/* ---- commands ---- */

/* Whether the command goes to the channel's applet (`card_command`: one the card answers itself whatever is selected). */
bool urdos_applet_rt_routes(const struct urdos_card *card, const uint8_t *apdu, size_t len, bool card_command);
/* The handler of a command routed to the channel's applet. */
uint16_t urdos_applet_rt_process(struct urdos_card *card, const struct urdos_command *cmd, struct urdos_response *resp);
/* The implicitly selected applet of the basic channel, due since the reset, selected before the first command. */
void urdos_applet_rt_before_command(struct urdos_card *card);
/*
 * Whether the next command's before-command call selects an applet (the basic channel's implicitly selected
 * one, due since the reset, exists): core/src/card.c runs that command in the platform's transaction.
 */
bool urdos_applet_rt_default_pending(struct urdos_card *card);
/* SELECT by DF name: `*applet` true when the name is an applet's, and then the answer is its selection's. */
uint16_t urdos_applet_rt_select(struct urdos_card *card, const struct urdos_command *cmd, struct urdos_response *resp, bool *applet);
/* After a SELECT someone else answered: the channel's applet deselected, or told of the SELECT. */
uint16_t urdos_applet_rt_after_select(struct urdos_card *card, const struct urdos_selection *before, const struct urdos_command *cmd,
                                      struct urdos_response *resp, uint16_t sw);
/* MANAGE CHANNEL OPEN made `channel` with the current one's selection: its applet selected there. */
uint16_t urdos_applet_rt_channel_opened(struct urdos_card *card, uint8_t channel);
/* MANAGE CHANNEL CLOSE of `channel`: its applet deselected first. */
void urdos_applet_rt_channel_closing(struct urdos_card *card, uint8_t channel);
/* Whether an applet holds the file for its own access (a file another application cannot use meanwhile). */
bool urdos_applet_rt_holds_file(const struct urdos_card *card, urdos_node file);
/*
 * An administration session over HTTP that applet `instance` (its AID) asked for has ended with `end` (urdos/scp81.h
 * urdos_scp81_end): the applet is told, if it is still that instance. Called from the session's own turn, never while an
 * applet runs; an instance deleted meanwhile, or none, is not told.
 */
void urdos_applet_rt_admin_session_ended(struct urdos_card *card, uint16_t instance, const uint8_t *aid, uint8_t aid_len, uint8_t end);

/* ---- the cross build's size probe ---- */

/* Every part of the runtime referenced so that a link keeps it, for the size report; never run. */
size_t urdos_applet_rt_probe(struct urdos_card *card, const uint8_t *in, size_t len);

/*
 * ---- what the runtime may call of UrdOS ----
 *
 * X(group, function): the group is the header of UrdOS that declares the function (urdos/<group>.h, or core/src/<group>.h
 * for internal; crypto_ext is the crypto library's header of the runtime's algorithms and its arena). The runtime's
 * files use no other function of UrdOS, called or taken by its address (tools/applet_rt_seam.py).
 */
#define URDOS_APPLET_RT_CALLS(X) \
    X(area, urdos_area_fill) X(area, urdos_area_read) X(area, urdos_area_ref_at) X(area, urdos_area_ref_inside) \
    X(area, urdos_area_ref_of) X(area, urdos_area_write) \
    X(platform, urdos_platform_area_close) X(platform, urdos_platform_area_extent) \
    X(platform, urdos_platform_area_info) X(platform, urdos_platform_area_open) \
    X(platform, urdos_platform_current) X(platform, urdos_platform_get) X(platform, urdos_platform_profile_about) \
    X(platform, urdos_platform_put) \
    X(store, urdos_crc32) \
    X(tx, urdos_tx_abort) X(tx, urdos_tx_begin) X(tx, urdos_tx_checkpoint) X(tx, urdos_tx_commit) \
    X(tx, urdos_tx_doom) \
    X(wipe, urdos_wipe) \
    X(fs, urdos_fs_child_by_sfi) X(fs, urdos_fs_cyclic_write) X(fs, urdos_fs_df_name) X(fs, urdos_fs_info) \
    X(fs, urdos_fs_is_directory) X(fs, urdos_fs_is_ef) X(fs, urdos_fs_mf) X(fs, urdos_fs_next_adf) \
    X(fs, urdos_fs_read_record) \
    X(cla, urdos_cla_decode) \
    X(atr, urdos_atr_build) \
    X(internal, urdos_access_check) X(internal, urdos_access_check_ins) X(internal, urdos_card_own_begin) \
    X(internal, urdos_card_own_commit) X(internal, urdos_card_random) X(internal, urdos_card_tx) \
    X(internal, urdos_channel_is_open) X(internal, urdos_domain_fs) X(internal, urdos_domain_session_end) \
    X(internal, urdos_exclusive_elsewhere) X(internal, urdos_find_command) X(internal, urdos_isdr_clear) \
    X(internal, urdos_lifecycle_for_read) X(internal, urdos_sd_status_forget) X(internal, urdos_tag_pointer_clear) \
    X(card, urdos_card_applet_areas) X(card, urdos_card_set_applet_rt) \
    X(sd, urdos_sd_by_aid) X(sd, urdos_sd_store_get) \
    X(sd_install, urdos_install_access_domain) X(sd_install, urdos_install_system_member) \
    X(elf_upgrade, urdos_elf_saved_root) X(elf_upgrade, urdos_elf_upgrade_context) \
    X(elf_upgrade, urdos_elf_upgrade_phase) \
    X(scp81, urdos_scp81_trigger_for) \
    X(toolkit, urdos_cat_object) X(toolkit, urdos_tk_clear_event) X(toolkit, urdos_tk_file_event) \
    X(toolkit, urdos_tk_is_event_set) X(toolkit, urdos_tk_menu_attribute) X(toolkit, urdos_tk_menu_enable) \
    X(toolkit, urdos_tk_menu_set) X(toolkit, urdos_tk_next_number) X(toolkit, urdos_tk_params_read) \
    X(toolkit, urdos_tk_poll_interval) X(toolkit, urdos_tk_poll_request) X(toolkit, urdos_tk_prioritized_pha) \
    X(toolkit, urdos_tk_proactive_available) X(toolkit, urdos_tk_send) X(toolkit, urdos_tk_service_allocate) \
    X(toolkit, urdos_tk_service_release) X(toolkit, urdos_tk_set_event) X(toolkit, urdos_tk_set_events) \
    X(toolkit, urdos_tk_timer_allocate) X(toolkit, urdos_tk_timer_release) X(toolkit, urdos_toolkit_entry_of) \
    X(toolkit, urdos_toolkit_install) X(toolkit, urdos_toolkit_install_record) \
    X(toolkit, urdos_toolkit_record_read) X(toolkit, urdos_toolkit_record_write) \
    X(toolkit, urdos_toolkit_set_applets) X(toolkit, urdos_toolkit_uninstall) \
    X(ctlv, urdos_ctlv_next) \
    X(crypto, urdos_aes_block) X(crypto, urdos_aes_clear) X(crypto, urdos_aes_set_key) \
    X(crypto, urdos_rsa_decrypt) X(crypto, urdos_rsa_sign) X(crypto, urdos_same_octets) X(crypto, urdos_x25519) \
    X(crypto, urdos_x25519_public_check) \
    X(crypto_ext, urdos_digest_chain) X(crypto_ext, urdos_digest_finish) X(crypto_ext, urdos_digest_set) \
    X(crypto_ext, urdos_digest_size) X(crypto_ext, urdos_digest_start) X(crypto_ext, urdos_digest_state_size) \
    X(crypto_ext, urdos_digest_update) X(crypto_ext, urdos_ec_domain) X(crypto_ext, urdos_ec_generate) \
    X(crypto_ext, urdos_ec_map) X(crypto_ext, urdos_ec_multiply) X(crypto_ext, urdos_ec_sign) \
    X(crypto_ext, urdos_ec_verify) X(crypto_ext, urdos_gcm_multiply) X(crypto_ext, urdos_hmac_finish) \
    X(crypto_ext, urdos_hmac_start) X(crypto_ext, urdos_rsa_check) X(crypto_ext, urdos_rsa_encrypt) \
    X(crypto_ext, urdos_rsa_public_raw)
#endif
