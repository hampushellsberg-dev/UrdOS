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
 * UrdOS: the platform, the owner of a storage that holds more than one file system
 * (a profile each, and the ISD-A).
 *
 * The storage is addressed in units (on the flash store: its logical pages). Its first units are the boot extent: a
 * header and, after it, the table of the platform's own slice, raw, two octets a unit. On the platform's slice lies
 * the platform's file system, which will hold what belongs to no profile: the registry, the tables of the profiles'
 * slices, the eUICC's keys and records. The slice's first units have fixed pages right behind the boot extent, so the
 * file system's header is found with no table read; every other unit takes a page at its first write.
 *
 * The platform owns the storage's one transaction. What is free is a bitmap in RAM, made from the tables at mount and
 * made again after an abort or a commit that did not hold.
 *
 * A profile has a slice of its own, for its file system. Its table is a file of the platform's (two octets a unit, so
 * a table costs what is used of it), and a record of the registry, another file of the platform's, says that the
 * profile is there: its state, its room and its table's file. Step 4b: nothing of ES10 is in the record yet.
 *
 * A profile owns a set of slices, not one. Beside its file system's, it may have two areas, slices that
 * hold no file system: its package area (the load files its applets come in) and its heap (their
 * persistent objects). The ISD-A has the same two at the platform's level, outside every profile. An area
 * is made when it is first needed, so a profile or a platform without one costs nothing more than before.
 */
#ifndef URDOS_PLATFORM_H
#define URDOS_PLATFORM_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/random.h"
#include "urdos/fs.h"
#include "urdos/slice.h"
#include "urdos/tx.h"

#define URDOS_PLATFORM_HEADER 32u
#define URDOS_PLATFORM_VERSION 1u

typedef enum {
    URDOS_PLATFORM_OK = 0,
    URDOS_PLATFORM_ERR_STORAGE,   /* the storage refused, or the transaction was not kept */
    URDOS_PLATFORM_ERR_FORMAT,    /* no platform here (a bare file system, an empty storage), another version, or tables that cannot be */
    URDOS_PLATFORM_ERR_PARAMETER, /* a shape the storage or the memory given does not hold; no such slot */
    URDOS_PLATFORM_ERR_STATE,     /* the slot holds a profile already, or none; no room to open one more */
    /* No room or no node left for a file of the platform's; nothing was changed and the transaction is as it was. */
    URDOS_PLATFORM_ERR_FULL
} urdos_platform_error;

/* What is fixed when a storage is formatted. */
typedef struct urdos_platform_shape {
    uint16_t room;    /* units of the platform's slice: the most its file system can ever take */
    uint16_t first;   /* of them, the units that have their pages from the start */
    uint16_t nodes;   /* the capacities of the platform's file system */
    uint16_t objects;
    uint16_t slots;   /* the profiles the registry has a record for */
    uint16_t reserve; /* pages no profile is promised: the platform's own records never fail for what a profile took */
} urdos_platform_shape;

/*
 * The registry's record of a profile, on the storage: version, state, room (2), the table's file identifier (2); the
 * rest is the record's room for what ES10 keeps of a profile (its ISD-P AID, its ICCID, its class, its rules, the file
 * of its metadata), 'FF' until the functions that write them are built, so that a record does not change its size
 * again and with it every image.
 */
#define URDOS_PROFILE_RECORD 64u
#define URDOS_PROFILE_RECORD_VERSION 2u
/*
 * The profiles whose tables are in RAM at one time: the enabled one on each eSIM Port, and the target of an installation.
 * Three in every build, whatever URDOS_MEP_ENABLED_MAX the core's build gives (urdos/mep.h): the platform's layout is
 * one, so that a port's sources and the core's agree on it whichever of the two sees the option.
 */
#define URDOS_PLATFORM_OPEN_MAX 3u

typedef enum {
    URDOS_PROFILE_INSTALLING = 1, /* being made: dropped at power-on by whoever installs */
    URDOS_PROFILE_DISABLED = 2,
    URDOS_PROFILE_ENABLED = 3,
    /*
     * No profile: the default file system, which the eUICC shows the device while no profile is enabled (SGP.22 v2.7
     * clause 3.4.3: it "SHALL contain at least the MF"). It has a slot and a slice as a profile has, is made once with
     * the platform, is never listed, enabled, disabled or dropped, and holds the card's seed for its random numbers
     * while it is the card's file system.
     */
    URDOS_PROFILE_DEFAULT = 4
} urdos_profile_state;

struct urdos_platform;
struct urdos_area;

/* An area's two kinds (urdos_platform_area_create). */
typedef enum {
    URDOS_AREA_PACKAGE = 0, /* the owner's load files, linked */
    URDOS_AREA_HEAP = 1     /* the owner's persistent objects (A4) */
} urdos_area_kind;
#define URDOS_AREA_KINDS 2u
/* The owner that is no profile: the ISD-A. A slot is below 255 (shape.slots is at most 255). */
#define URDOS_AREA_ISDA 0x00FFu
/* The areas whose tables are in RAM at one time: the enabled profile's two, an installation's target's two, the ISD-A's two. */
#define URDOS_PLATFORM_AREAS_OPEN_MAX 6u

/* A profile whose slice is in use: its table in RAM (the caller's memory), its file system mounted on `slice.storage`. */
typedef struct urdos_profile {
    struct urdos_platform *platform;
    urdos_slice slice;
    uint16_t *table;
    uint16_t room;
    uint16_t slot;
    urdos_node table_file;
    bool open;
    urdos_fs *fs; /* what the caller mounted on the slice and said so (urdos_platform_profile_bind), or NULL */
    /* MEP: a view of the default file system (urdos_platform_default_view), not among the platform's opened profiles. */
    bool view;
} urdos_profile;

/* The memory a platform works in, the caller's: a table entry for each unit of its room, a bit for each page. */
typedef struct urdos_platform_memory {
    uint16_t *table;
    uint16_t table_entries;
    uint8_t *bitmap;
    uint16_t bitmap_octets;
} urdos_platform_memory;

typedef struct urdos_platform {
    urdos_tx tx;
    urdos_slice slice;
    urdos_fs fs;
    const urdos_storage *storage;
    urdos_platform_memory memory;
    urdos_platform_shape shape;
    urdos_node registry;
    urdos_profile *opened[URDOS_PLATFORM_OPEN_MAX];
    struct urdos_area *areas[URDOS_PLATFORM_AREAS_OPEN_MAX]; /* the opened areas, read again with the rest after an abort */
    uint32_t closed_promised; /* the promises of the profiles that are not open, in pages */
    bool promises_stale;
    uint32_t unit;
    uint16_t pages; /* units of the storage */
    uint16_t boot;  /* of them, the boot extent's */
    bool bitmap_stale;
    bool mounted;
    /*
     * MEP: a count, RAM only, moved by every change of what an eSIM Port shows (a switch, a state written,
     * a profile dropped or deleted, the opened profiles read again after an abort). A card that is one eSIM Port of
     * several compares it with the count it last saw before each command (core/src/card.c), and mounts again when its
     * port's slot is another. Its value means nothing; only that it moved.
     */
    uint32_t moves;
} urdos_platform;

/* The units of the boot extent for a room: the header and two octets a unit. 0 for a unit size that cannot be. */
uint16_t urdos_platform_boot_units(uint32_t unit, uint16_t room);

/* A storage made a platform's: the boot extent, and an empty file system on the platform's slice. One transaction. */
urdos_platform_error urdos_platform_format(urdos_platform *platform, const urdos_storage *storage, uint32_t unit,
                                           const urdos_platform_shape *shape, const urdos_platform_memory *memory);
urdos_platform_error urdos_platform_mount(urdos_platform *platform, const urdos_storage *storage, uint32_t unit,
                                          const urdos_platform_memory *memory);

/*
 * The pages above the end of the platform's file system given back, after a compaction; the first units keep theirs
 * whatever the end is. Inside the transaction.
 */
bool urdos_platform_trim(urdos_platform *platform);
/* The pages nobody has. */
uint16_t urdos_platform_free_pages(urdos_platform *platform);
/*
 * Room is counted by promise, never by what is taken: a file's body is given its octets when it is made and takes
 * its pages only when they are written, in the platform's file system and in every profile's, open or not. What can
 * still be promised is the free pages less every promise not yet taken.
 */
uint16_t urdos_platform_room_pages(urdos_platform *platform);
/*
 * Whether `octets` more of content can be promised to the file system on `slice` (the platform's own or an opened
 * profile's): the content's units, and a margin for the tables one command touches (the node's entry, the header, a PIN
 * and an object entry; for a profile the entries of its table in the platform's file). A profile is never promised the
 * reserve. The file systems ask this themselves before they give a body room (`urdos_storage.room`); when the answer
 * would be no inside a transaction, what lies above the content of every file system the platform can reach is given
 * back first (the others compacted before, the asking one by itself), and it is counted again.
 */
bool urdos_platform_fits(urdos_platform *platform, urdos_slice *slice, uint32_t octets);
/*
 * What urdos_platform_fits gives back when room runs short, given back now: the gaps
 * of the platform's file system and of every opened profile's closed, and the pages above
 * their content returned. For a figure that becomes lasting (ConfigureISDP's room for a new
 * profile). False on a storage that refuses, the transaction doomed. Inside the transaction.
 */
bool urdos_platform_reclaim(urdos_platform *platform);
/* Whose a page is. */
typedef enum {
    URDOS_PAGE_FREE = 0,
    URDOS_PAGE_BOOT,
    URDOS_PAGE_PLATFORM,
    URDOS_PAGE_PROFILE,
    URDOS_PAGE_NONE, /* no page of the storage */
    URDOS_PAGE_ISDA  /* a page of one of the ISD-A's areas; a profile's areas' pages are URDOS_PAGE_PROFILE */
} urdos_page_owner;
urdos_page_owner urdos_platform_page_owner(const urdos_platform *platform, uint16_t page);

/*
 * ---- what the eUICC holds of itself ----
 *
 * X(name, file identifier, the most octets): each a file of the platform's file system, as long as its content
 *. The EID is 16 octets (SGP.02 v4.2 clause 2.2.2: 32 digits); the certificates are
 * CERT.EUICC.ECDSA and CERT.EUM.ECDSA of each set of curve parameters the card declares (SGP.22 v2.7 clause 2.6.7.1),
 * in DER; the CI keys are records of URDOS_PLATFORM_CI_RECORD octets; the default SM-DP+ address is the text of SGP.22
 * v2.7 clause 5.7.4. '70A0' (the ISD-A's area names) and '6100' to '62FF' (the areas' tables) are taken: core/src/platform.c
 * refuses an item there at compile time.
 */
/* '7020' ('7012' is JC_VIEWS, '7019' the IPAe's listening port). */
#define URDOS_PLATFORM_SUSPENDED_FID 0x7020u
#define URDOS_PLATFORM_SUSPENDED_MOST 1024u
/* The ECASD's stage, whose blocks core/src/ecasd.c appends in place. */
#define URDOS_PLATFORM_ECASD_STAGE_FID 0x7061u
#define URDOS_PLATFORM_ITEMS(X)            \
    X(EID, 0x7001u, 16u)                   \
    X(CERT_EUICC_NIST, 0x7002u, 1024u)     \
    X(CERT_EUICC_BRP, 0x7003u, 1024u)      \
    X(CERT_EUM_NIST, 0x7004u, 1024u)       \
    X(CERT_EUM_BRP, 0x7005u, 1024u)        \
    X(CI_KEYS, 0x7006u, 4u * 87u)          \
    X(DEFAULT_DP_ADDRESS, 0x7007u, 255u)   \
    /* An eUICCMemoryReset begun and not ended: its form and its options (core/src/isdr.c). */ \
    X(MEMORY_RESET_INTENT, 0x7008u, 5u)    \
    /* The default SM-DP+ address the card was made with, which a memory reset puts back (SGP.22 v2.7 clause 5.7.19). */ \
    X(DEFAULT_DP_ADDRESS_INITIAL, 0x7009u, 255u) \
    /* The Root SM-DS address, an FQDN the card is made with ("Provide the address of the Root SM-DS", SGP.22 v2.7 \
     * clause 2.4.9; clause 5.7.3); no function of the card changes it. */ \
    X(ROOT_DS_ADDRESS, 0x700Au, 255u) \
    /* The Rules Authorisation Table, the EUM's (SGP.22 v2.7 clause 2.9.2; urdos/rat.h): its rules in DER, one after the \
     * other; no function of the card changes it, eUICCMemoryReset included. URDOS_RAT_OCTETS_MAX is this most. */ \
    X(RAT, 0x700Bu, 512u) \
    /* The eIM configuration's directory, per slot its state, counterValue and associationToken (SGP.32 v1.3 clause \
     * 2.11.1.1.1; core/src/eim_config.h): a version octet and 9 octets for each of URDOS_EIM_CONFIGS_MAX (4). */ \
    X(EIM_CONFIG, 0x700Cu, 37u) \
    /* The association token counter, which no function of the card resets, eUICCMemoryReset
     * included (clause \ 2.11.1.1.1); the factory reset of an OS update without RETAIN does (GONE
     * in core/src/osupdate_life.c \ URDOS_OSU_RESET_ROWS: the store is made again from nothing). */ \
    X(EIM_TOKEN, 0x700Du, 4u) \
    /* What core/src/psmo.c keeps of the rollback, fallback and immediate enabling mechanisms of SGP.32 v1.3 \
     * (core/src/psmo.h), one length always: URDOS_PSMO_STATE_OCTETS is this most. */ \
    X(DEVICE_STATE, 0x700Eu, 146u) \
    /* The EUM's SAS accreditation number, as EUICCInfo2's sasAcreditationNumber carries it (SGP.22 v2.7 clause
     * 5.7.8, \ page 206: "SHALL contain the accreditation number obtained by the EUM"), UTF-8, made with the card
     * and changed by no \ function; absent, the card answers it empty. URDOS_PLATFORM_SAS_OCTETS is this most. */ \
    X(SAS_NUMBER, 0x700Fu, 64u) \
    /* The faults a countermeasure detected (core/src/fault_count.c): a version
     * octet, \ the count big-endian in two octets, the source of the last one. In every build, with the applet runtime
     * and \ without it, only core/src/fault_count.c writes it (urdos_applet_rt_fault_record): for a fault the card
     * detects \ itself (core/src/card.c card_fault, a page of the store whose tag does not hold) and, in a build with the
     * runtime, \ for the runtime's own; the factory reset of an OS update makes it 0 again (urdos/osupdate.h, GONE). */ \
    X(FAULTS, 0x7010u, 4u) \
    /* The count of FAULTS at which the card goes to TERMINATED and wipes itself (\ urdos/lifecycle.h):
     * two octets big-endian, made with the image and changed by no function; absent or damaged: \
     * URDOS_FAULT_LIMIT_DEFAULT; URDOS_FAULT_LIMIT_NEVER: never (test images). */ \
    X(FAULT_LIMIT, 0x7011u, 2u) \
    /* The FileView objects of uicc.access, permanent entry point \ objects (TS 102 241
     * v18.1 clause 5.1): a version octet and a record of 43 octets for each of the 16
     * (the runtime's \ most is this), written in the command's transaction when a view
     * is made or its persistent \ context changes, read at each start of the card. */ \
    X(JC_VIEWS, 0x7012u, 689u) \
    /* What the IPAe keeps over a power cut, the state changes owed to each eIM and the
     * device last seen \ (urdos/ipae.h, core/src/ipae_state.c): URDOS_IPAE_STATE_OCTETS. */ \
    X(IPAE_STATE, 0x7014u, 14u) \
    /* A107: the CRLs of the eIM's TLS CA, CertificateLists of RFC 5280 clause 5.1 in DER one after another, made
     * \ with the image (SGP.32 v1.3 clause 2.7.3; urdos/tls_policy.h, core/src/ipae.c); never read for DTLS. */ \
    X(EIM_TLS_CRL, 0x7015u, 1024u) \
    /* The TCP port the IPAe listens on in UICC Server Mode for eIM Package Injection (SGP.32 v1.3 \ clause
     * 3.1.1.2, "implementation specific"; TS 102 223 v18.3 clause 6.4.27.5), two octets big-endian, written
     * with \ the eIM's configuration or made with the image; absent or 0: no listening (core/src/ipae.c). */ \
    X(EIM_INJECT_PORT, 0x7019u, 2u) \
    /* '7034' to '7037': the USAT Interpreter's store (TS 31.114 v8.0.0 clauses 5.3.1, 6.1.2; \ core/src/usat_store.c,
     * urdos/usat_interp.h URDOS_UI_*_MOST are these mosts): its Configuration Sets, the keys of \ their
     * configurations, its other data (issuer variables, bearer specific data sets, texts, menu entries, events, \
     * plug-ins) and its page pool; written when personalised or administered, never in the default image. */ \
    X(UI_CONFIGS, 0x7034u, 1185u) \
    X(UI_KEYS, 0x7035u, 625u) \
    X(UI_DATA, 0x7036u, 1024u) \
    X(UI_PAGES, 0x7037u, 2048u) \
    /* The status SUSPEND UICC stored (TS 102 221 v18.4 clause 11.1.22.2.2,
     * core/src/cmd_suspend.c), \ until a resume or clause 14.5.6 deletes it. */ \
    X(SUSPENDED, URDOS_PLATFORM_SUSPENDED_FID, URDOS_PLATFORM_SUSPENDED_MOST) \
    /* Sweep SGP.32-v1.3-1 r13: an unused one-time key pair kept for a retry (SGP.22 v2.7 clauses 3.1.5, \ 5.7.7,
     * 5.7.14), core/src/rsp_session.c's record of URDOS_RSP_KEPT_OCTETS: curve, SM-DP+ OID, otSK, otPK. */ \
    X(RSP_OT_KEY, 0x7016u, 131u) \
    /* C18: the lower time reference of SGP.22 v3.1 clause 4.6.3.1, YYYYMMDDHHMMSS in 8 octets big-endian;
     * \ made with the image ("An initial value SHALL be set during production"); absent: none yet. */ \
    X(RSP_LTR, 0x7017u, 8u) \
    /* What SGP.22 v2.7 LoadCRL leaves (clause \ 5.7.12 steps 1 to 4, clause 4.6.3),
     * urdos/crl.h's record of URDOS_CRL_KEPT_LEN octets: the time reference, a state \ per CI
     * key, the revoked certificates; written whole, so that steps 3 and 4 are one write. */ \
    X(CRL_KEPT, 0x7040u, 772u) \
    /* Items 0x7050 to 0x7053 given, launch: the card issuer's policy of \ GP Amendment D v1.1.2
     * clause 6.1 ("these keys should be encrypted with a key of same or higher strength. The card \
     * issuer may require that this recommendation be enforced"), one octet made with the image: 1
     * enforced (a key \ longer than the Key-DEK that deciphers it is refused, urdos_sd_dek_strength),
     * anything else or absent: not. A \ policy, no key: it opens nothing in a domain. */ \
    X(KEY_DEK_POLICY, 0x7050u, 1u) \
    /* '7054': the ISD-A as the factory made it, record, key \ sets and areas
     * (urdos/osupdate.h URDOS_OSU_ISDA_MAX), kept through a factory reset and made again from it. */ \
    X(FACTORY_ISDA, 0x7054u, 787u) \
    /* '7055': the ISD-R's key sets as the factory gave them (urdos/ \ osupdate.h
     * URDOS_OSU_ISDR_MAX), kept through a factory reset as the ISD-A's are, its record made again with them. */ \
    X(FACTORY_ISDR, 0x7055u, 236u) \
    /* '705C': the \ ELF Upgrade Session of GP Amendment H v1.1 clause 3.1
     * (urdos/elf_upgrade.h URDOS_ELF_RECORD_OCTETS), written in the \ command's
     * transaction and at each step of a phase; absent: NO_UPGRADE_SESSION. */ \
    X(ELF_UPGRADE, 0x705Cu, 3522u) \
    /* '7018', '7060' to '7063' ('7062', '7063' unused): \ CI_INFO: what SGP.22 v2.7 clause 2.4.2 (page 27)
     * has stored with each PK.CI.ECDSA beside the curve, key and key \ identifier CI_KEYS holds: the
     * certificate serial number and the GSMA CI OID (v3.1 page 32: "eSIM Certificate \ Issuer OID"), and
     * the hash of the CI certificate's subject for RFC 5280 clause 6.1.1 (d)'s name chaining (row \ A344);
     * one record of URDOS_CI_INFO_RECORD per CI_KEYS record, in the same order (urdos/ci_info.h). Absent
     * (an \ image without it): the CI is held by its key and identifier alone. \ ECASD_KEYS: the ECASD's
     * EUM key set for key and certificate renewal (SGP.22 v2.7 clause 2.4.2, page 27, \ "SHOULD"; row
     * A322), made with the image and changed by no function, so that it is the set the \ factory gave and
     * the set in use at once (urdos/ecasd.h); a factory reset makes the ECASD's record again from it. */ \
    X(CI_INFO, 0x7018u, 1u + 4u * 86u) \
    X(ECASD_KEYS, 0x7060u, 3u + 3u * 32u) \
    /* ECASD_STAGE: the blocks of a renewal sequence as they came, until its last block takes them (urdos/ecasd.h). */ \
    X(ECASD_STAGE, URDOS_PLATFORM_ECASD_STAGE_FID, 1600u) \
    /* '7068' to '706B' given in the assignment: the IPAe's \ settings (urdos/ipae_settings.h
     * URDOS_IPAE_SETTINGS_OCTETS) as an eIM's signed eCO set them, written only then; \ the
     * same as the image made them, written by urdos-mkimage only; the last mobile country
     * code the IPAe saw \ (URDOS_IPAE_MCC_OCTETS), written only when it changes. '706B' is
     * kept free. Absent: the item below, then the \ defaults; no code seen. */ \
    X(IPAE_SETTINGS, 0x7068u, 19u) \
    X(IPAE_SETTINGS_INITIAL, 0x7069u, 19u) \
    X(IPAE_MCC, 0x706Au, 4u) \
    /* '706C' given, '7064' to '706B' are other agents': the HPSIM's poll interval \ (TS 31.104 v19 clause
     * 8.5 gives no value, "appropriate value"), four octets big-endian, \ seconds from the end of one
     * poll's session to the next poll; made with the image and changed by no function; \ absent, 0 or of
     * another length: one registration and no repeat (core/src/hpsim.c urdos_hpsim_interval_platform). */ \
    X(HPSIM_POLL_INTERVAL, 0x706Cu, 4u)
/*
 * A489: where the ELF_UPGRADE record names its owner, the profile's slot whose package area the session upgrades
 * (or URDOS_AREA_ISDA): two octets big-endian at this octet (core/src/elf_upgrade.c code_record, which refuses to
 * write a record whose owner is elsewhere). A profile's deletion, and so an eUICC memory reset, drops the record
 * when its owner is the slot it empties (core/src/platform.c drop): a session whose owner is gone is no session.
 */
#define URDOS_PLATFORM_ELF_OWNER_AT 13u
/*
 * Numbers reserved and not items: '7038' to '703B' for the SCWS (which keeps its
 * store in the module file URDOS_PLATFORM_FILE_SCWS instead); '7051' to '7053'
 * beside KEY_DEK_POLICY; '7056' and '7057' ('7054' is FACTORY_ISDA, '7055'
 * FACTORY_ISDR), unused: the OS's life (its record) is in the Pico 2's OS update
 * region outside the store (ports/pico2/osboot.h), since the store is what a factory
 * reset and a deletion wipe; '7058' to '705B', not taken. '705C' is ELF_UPGRADE (the
 * ISD-R's OTA counters are its record's object, urdos/ota_counter.h).
 */

typedef enum {
#define URDOS_PLATFORM_ITEM_ENUM(name, fid, most) URDOS_PLATFORM_##name,
    URDOS_PLATFORM_ITEMS(URDOS_PLATFORM_ITEM_ENUM)
#undef URDOS_PLATFORM_ITEM_ENUM
    URDOS_PLATFORM_ITEM_COUNT
} urdos_platform_item;

/* The two items' other names, kept as aliases: the applet
 * runtime (subprojects/urdos-rt) and its tests name them so. */
#define URDOS_PLATFORM_JC_FAULTS URDOS_PLATFORM_FAULTS
#define URDOS_PLATFORM_JC_FAULT_LIMIT URDOS_PLATFORM_FAULT_LIMIT

/* A CI public key as the card holds it: the curve (1 for NIST P-256, 2 for brainpoolP256r1), the length of the key identifier, 20 octets of it, the point '04' X Y. */
#define URDOS_PLATFORM_CI_RECORD 87u
/* URDOS_PLATFORM_SAS_NUMBER's most: 64 octets hold any number of SIZE(0..64) characters in ASCII. */
#define URDOS_PLATFORM_SAS_OCTETS 64u
/* A private key of a 256-bit curve. */
#define URDOS_PLATFORM_KEY_LEN 32u

/* An item written whole: made, or replaced by one of any length up to its most. A length of nothing removes it. Inside the transaction. */
urdos_platform_error urdos_platform_put(urdos_platform *platform, urdos_platform_item item, const uint8_t *data, size_t len);
/* An item read whole; false when it is not there or longer than `cap`. */
bool urdos_platform_get(const urdos_platform *platform, urdos_platform_item item, uint8_t *out, size_t cap, size_t *len);
/*
 * SK.EUICC.ECDSA of a curve: an object of the platform's file system, which no command reads and whose octets are
 * wiped where they lie when it goes. Written once: a second key for the same curve is refused.
 */
urdos_platform_error urdos_platform_key_put(urdos_platform *platform, uint8_t curve, const uint8_t key[URDOS_PLATFORM_KEY_LEN]);
bool urdos_platform_key_get(const urdos_platform *platform, uint8_t curve, uint8_t key[URDOS_PLATFORM_KEY_LEN]);
/*
 * A322: SK.EUICC.ECDSA of a curve removed, its octets wiped where they lay, so that the ECASD's renewal
 * (urdos/ecasd.h) can put another in the same transaction. OK when there was none. Inside the transaction.
 */
urdos_platform_error urdos_platform_key_remove(urdos_platform *platform, uint8_t curve);

/*
 * The profiles. Every call that changes something is made inside the platform's transaction and is kept or undone
 * with it; after an abort a profile that was opened is read again, and one whose record went with the abort is closed.
 */
/* A record and an empty table for a profile of `room` units in a free slot; its state is "installing". */
urdos_platform_error urdos_platform_profile_create(urdos_platform *platform, uint16_t slot, uint16_t room);
/*
 * What the registry keeps of a profile for the ES10 functions. Its ISD-P AID is the eUICC's to allocate (SGP.22 v2.7
 * Annex H: "eUICC within a range defined in GSMA ESIM Technical Specification"), and is the slot's: 'A0 00 00 05 59
 * 10 10 FF FF FF FF 89', then '00 00 10' and the slot's number added to it, then '00' (SGP.02 v4.2 Annex H: '00 00 10'
 * to '00 FF FF' are the ISD-Ps'). The ICCID is as EF.ICCID has it; the class is 0 test, 1 provisioning, 2 operational
 * (SGP.22 v2.7 clause 5.7.15); the rules are PprIds as a mask, bit n for named bit n.
 */
#define URDOS_PROFILE_ICCID_LEN 10u
#define URDOS_PROFILE_AID_LEN 16u
typedef struct urdos_profile_about {
    uint8_t state;         /* urdos_profile_state */
    bool described;        /* the three below were written */
    uint8_t profile_class;
    uint8_t ppr;
    /* The operational profile that was enabled before the first test profile was (urdos_platform_profile_resume). */
    bool resume;
    /* Made with the card (urdos_platform_profile_preinstalled), not loaded in the field: the memory reset tells test profiles apart by it. */
    bool preinstalled;
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    uint8_t aid[URDOS_PROFILE_AID_LEN];
} urdos_profile_about;

/* The ICCID, class and rules of a profile into its record. Inside the transaction. */
urdos_platform_error urdos_platform_profile_describe(urdos_platform *platform, uint16_t slot, const uint8_t iccid[URDOS_PROFILE_ICCID_LEN],
                                                     uint8_t profile_class, uint8_t ppr);
/*
 * SGP.22 v2.7 clauses 5.7.16 and 5.7.17 name one profile beside the enabled one: "an Operational Profile was in Enabled
 * state before the (first) Test Profile was enabled". It is marked in its record, so a deletion takes the mark with it.
 * `slot` gets the mark and every other record loses it; URDOS_SLOT_NONE clears it. Inside the transaction.
 */
urdos_platform_error urdos_platform_profile_resume(urdos_platform *platform, uint16_t slot);
/*
 * MEP: the same mark per eSIM Port (SGP.22 v3.1 clause 5.7.16, page 346: "an Operational Profile was in Enabled state
 * before the (first) Test Profile was enabled on the Target Port"): `slot` gets the mark and the records whose port is
 * `port` lose it, URDOS_SLOT_NONE clears it on that port alone. A record's port is the one it was enabled on last
 * (urdos_platform_profile_port). urdos_platform_profile_resume is this on every port at once.
 */
urdos_platform_error urdos_platform_profile_resume_on(urdos_platform *platform, uint8_t port, uint16_t slot);
/*
 * A profile made with the card, by the image tool, and not loaded in the field. SGP.22 v2.7 clause 5.7.19 and SGP.32 v1.3
 * clause 5.9.5 delete "Test Profiles that were not pre-installed" by one option and (SGP.32) the pre-installed ones by
 * another, and leave "the identification of pre-installed Test Profiles" to the card: this mark is it. Inside the
 * transaction.
 */
urdos_platform_error urdos_platform_profile_preinstalled(urdos_platform *platform, uint16_t slot);
/* The record of a profile; false for a slot that holds none (an empty one, or the default file system's). */
bool urdos_platform_profile_about(const urdos_platform *platform, uint16_t slot, urdos_profile_about *about);
/* What the registry says of a slot; false for a slot that holds no profile. */
bool urdos_platform_profile_info(const urdos_platform *platform, uint16_t slot, uint8_t *state, uint16_t *room);
/*
 * MEP (SGP.22 v3.1 clause 2.12, page 77: "Each eSIM Port SHALL be assigned to at most one Enabled Profile
 * at any point in time. Each Profile SHALL be assigned to at most one eSIM Port at any point in time"). The registry's
 * record keeps the eSIM Port a profile is enabled on, or was enabled on last: an octet of the record's room, 'FF' read as
 * port 0, so that a record written before MEP, and every record of a card that enables on port 0 alone, is as it was. A
 * port is below URDOS_MEP_ENABLED_MAX (urdos/mep.h): a build without the option has port 0 alone, and every call below
 * that names another is refused (URDOS_PLATFORM_ERR_PARAMETER). False: no profile in the slot.
 */
bool urdos_platform_profile_port(const urdos_platform *platform, uint16_t slot, uint8_t *port);
/*
 * A profile's state written, on eSIM Port 0. "Enabled" is refused (URDOS_PLATFORM_ERR_STATE) while another profile is
 * enabled on that port: one profile is enabled on a port at most, and a change from one to another is
 * urdos_platform_switch. urdos_platform_profile_set_state_on: the same on `port`.
 */
urdos_platform_error urdos_platform_profile_set_state(urdos_platform *platform, uint16_t slot, urdos_profile_state state);
urdos_platform_error urdos_platform_profile_set_state_on(urdos_platform *platform, uint8_t port, uint16_t slot, urdos_profile_state state);
/*
 * The one change of the enabled profile, in the transaction that is open (SGP.22 v2.7 clause 5.7.16: "in an atomic
 * way"): `off` is disabled and `on` enabled. URDOS_SLOT_NONE for `off`: no profile is enabled now; for `on`: none is
 * after it. Refused with nothing written (URDOS_PLATFORM_ERR_STATE) when `off` is not the enabled profile, when another
 * profile than `off` is enabled, or when `on` is not a disabled profile.
 */
#define URDOS_SLOT_NONE 0xFFFFu
urdos_platform_error urdos_platform_switch(urdos_platform *platform, uint16_t off, uint16_t on);
/*
 * MEP: the change on eSIM Port `port`: `off` is the profile enabled on that port (or URDOS_SLOT_NONE when none is), `on`
 * a disabled profile, which is enabled on that port. urdos_platform_switch is this on the port `off` is enabled on, or
 * port 0 when `off` names none.
 */
urdos_platform_error urdos_platform_switch_on(urdos_platform *platform, uint8_t port, uint16_t off, uint16_t on);
/*
 * The same change, marked to be carried out later (SGP.22 v2.7 clauses 5.7.16, 5.7.17 with the refresh flag:
 * "mark the currently enabled Profile (if any) as 'to be disabled', mark the target Profile as 'to be
 * enabled'"): checked as urdos_platform_switch checks it, and refused (URDOS_PLATFORM_ERR_STATE) while marks
 * are there already. Inside the transaction. `v3_peer` (A338): the change was asked by a peer of SGP.22 v3,
 * whose rules decide its notifications (SGP.22 v3.1 clause 2.4.5.3, page 36); kept with the marks, a bit of
 * the mark record, so that a power cut between the mark and the start that carries it out does not lose it.
 */
urdos_platform_error urdos_platform_mark_switch(urdos_platform *platform, uint16_t off, uint16_t on, bool v3_peer);
/*
 * MEP: the same on eSIM Port `port`; the port is kept in the record of `on` (or of `off` when `on` names none), where the
 * carrying out reads it (urdos_platform_carry_out). urdos_platform_mark_switch is this on the port urdos_platform_switch
 * takes. One change is marked at a time on the card, whatever its port.
 */
urdos_platform_error urdos_platform_mark_switch_on(urdos_platform *platform, uint8_t port, uint16_t off, uint16_t on, bool v3_peer);
/* The port of the marked change; false with nothing marked. */
bool urdos_platform_marked_port(const urdos_platform *platform, uint8_t *port);
/* Whether a change is marked, and its two slots (URDOS_SLOT_NONE for a side that names none). */
bool urdos_platform_marked(const urdos_platform *platform, uint16_t *off, uint16_t *on);
/* Whether a marked change was asked by a v3 peer (urdos_platform_mark_switch); false with nothing marked. */
bool urdos_platform_marked_v3(const urdos_platform *platform);
/* The marks removed, nothing changed. Inside the transaction. */
urdos_platform_error urdos_platform_unmark(urdos_platform *platform);
/* The marked change made and the marks removed, in the transaction that is open; URDOS_PLATFORM_OK with none marked. */
urdos_platform_error urdos_platform_carry_out(urdos_platform *platform);
/* The profile's slice made ready on `table` (an entry for each unit of its room at least). */
urdos_platform_error urdos_platform_profile_open(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                 uint16_t entries);
/*
 * The file system the caller has mounted on the profile's slice. The platform mounts it again after an abort or a commit
 * that did not hold (its counts are RAM), and compacts it when room runs out elsewhere.
 */
void urdos_platform_profile_bind(urdos_profile *profile, urdos_fs *fs);
void urdos_platform_profile_close(urdos_profile *profile);
/*
 * An opened profile gone: every page it had is written 'FF' whole before it is free (a page given back holds what its
 * owner left, and a profile's pages hold its keys), then its table and its record. The profile is closed.
 */
urdos_platform_error urdos_platform_profile_delete(urdos_profile *profile);
/*
 * The default file system made in a slot: its record, its slice opened on `table`, and on it a file system with the
 * MF and nothing else, mounted as `fs` and bound. Inside the transaction.
 */
urdos_platform_error urdos_platform_default_create(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                   uint16_t entries, urdos_fs *fs);
/*
 * The seed of the card's random numbers (urdos/card.h, urdos_card_random): the card's, not a profile's, so a card with
 * a platform keeps it here and has it whichever profile is enabled, and with none. Put: made, or replaced, inside the
 * transaction that is open. Get: false when the platform holds none.
 */
urdos_platform_error urdos_platform_seed_put(urdos_platform *platform, const uint8_t seed[URDOS_RANDOM_SEED_LEN]);
bool urdos_platform_seed_get(const urdos_platform *platform, uint8_t seed[URDOS_RANDOM_SEED_LEN]);
/*
 * The slot whose file system is the card's now: the enabled profile's, or with none enabled the default file
 * system's. False for a platform that has neither.
 */
bool urdos_platform_current(const urdos_platform *platform, uint16_t *slot, bool *enabled);
/*
 * MEP: the same for eSIM Port `port`: the profile enabled on it, or with none the default file system's slot (SGP.22
 * v3.1 clause 3.4.1, page 140: "If the eUICC does not contain an Enabled Profile on an eSIM Port, but only the default
 * file system ..."; clause 3.4.3). urdos_platform_current is this on port 0.
 */
bool urdos_platform_current_on(const urdos_platform *platform, uint8_t port, uint16_t *slot, bool *enabled);
/* The enabled profiles, on every port. */
uint8_t urdos_platform_enabled_count(const urdos_platform *platform);
/*
 * MEP: the default file system seen from a second eSIM Port while another port has it open (urdos_platform_profile_open
 * refuses a slot opened already): its table read into `table` and its slice attached over it, the profile not among the
 * platform's opened ones. A view takes no page and keeps no entry: every write through it that needs one is refused.
 * The default file system's rules refuse every write to it (its MF and EF UMPC, core/src/platform.c default_mf_rule),
 * so a view and the opened profile read the same content. Read again when the platform's `moves` moved
 * (core/src/card.c). URDOS_PLATFORM_ERR_STATE for a slot that is not the default file system.
 */
urdos_platform_error urdos_platform_default_view(urdos_platform *platform, uint16_t slot, urdos_profile *profile, uint16_t *table,
                                                 uint16_t entries);
/* The same of a profile that is not open, by its slot: nothing of it has to be in RAM. */
urdos_platform_error urdos_platform_profile_drop(urdos_platform *platform, uint16_t slot);
/*
 * At power-on, inside a transaction: every profile whose installation did not end (its record still says
 * "installing") is dropped, its pages wiped and free. An installation is many transactions, and this is what makes it
 * whole or absent (urdos/package.h, urdos_install_begin_in_place).
 */
urdos_platform_error urdos_platform_recover(urdos_platform *platform, uint16_t *dropped);

/*
 * ---- the files of the platform's file system that another module keeps ----
 *
 * What a module of the eUICC keeps in the platform and the platform does not read: a profile's metadata, a file a slot
 * (urdos/metadata.h), and the notifications with the eUICC's sequence number (urdos/notify.h). Each is a transparent
 * file of the platform's MF by its identifier, from '7200' on; the registry, the items and the tables below that are
 * the platform's alone and are refused here. Every change is made inside the transaction.
 */
#define URDOS_PLATFORM_FILE_FIRST 0x7200u
/* The registry has at most 255 slots, so the metadata's identifiers end below the notifications'. */
#define URDOS_PLATFORM_FILE_METADATA(slot) ((uint16_t)(0x7200u + (slot)))
#define URDOS_PLATFORM_FILE_NOTIFICATIONS 0x7300u
/* An Associated eIM's configuration, by its slot (fewer than 16), in one of two files (core/src/eim_config.h). */
#define URDOS_PLATFORM_FILE_EIM(slot) ((uint16_t)(0x7400u + (slot)))
#define URDOS_PLATFORM_FILE_EIM_OTHER(slot) ((uint16_t)(0x7410u + (slot)))
/* What ProfileRollback needs of the package that granted it (core/src/eim_package.c, urdos_eim_rollback_basis). */
#define URDOS_PLATFORM_FILE_EIM_ROLLBACK 0x7420u
/*
 * The USAT Interpreter's PKI and PIN management plug-ins' keys, PINs and PUKs (TS 31.113 v8.0.0
 * Annex D, E.3; core/src/usat_plugin.c, urdos/usat_plugin.h URDOS_UI_PLUGIN_FILE_OCTETS),
 * written when personalised and by the plug-ins' own counters, read by no command.
 */
#define URDOS_PLATFORM_FILE_UI_PLUGINS 0x7440u
/*
 * The Smartcard Web Server's store, every profile's SCWS (core/src/scws_card.c,
 * urdos/scws.h URDOS_SCWS_FILE). Items '7038' to '703B' are reserved for it as well.
 */
#define URDOS_PLATFORM_FILE_SCWS 0x7438u
/*
 * Files of a profile kept by their modules, by its slot, each dropped with the profile
 * (urdos_platform_profile_drop): '7500' + slot the connectivity parameters
 * (urdos/connectivity.h URDOS_CONNECTIVITY_FILE), '7600' + slot the RPM configuration
 * (urdos/rpm.h URDOS_RPM_FILE), '7700' + slot the EnterpriseConfiguration (urdos/enterprise.h
 * URDOS_ENTERPRISE_FILE). The registry's 255 slots keep each range below the next.
 */
/*
 * The file to `size` octets: made when it is not there (it reads 'FF' and takes no page until it is written), grown
 * ('FF') or cut (what goes is wiped) when it is, removed for a size of nothing. URDOS_PLATFORM_ERR_FULL when the
 * platform cannot promise the room or has no node left: the file is as it was, and so is the transaction.
 */
urdos_platform_error urdos_platform_file_resize(urdos_platform *platform, uint16_t fid, uint32_t size);
/* Its size; false when it is not there. */
bool urdos_platform_file_size(const urdos_platform *platform, uint16_t fid, uint32_t *size);
/* Both refuse a range that is not inside the file. */
bool urdos_platform_file_read(const urdos_platform *platform, uint16_t fid, uint32_t offset, uint8_t *out, size_t len);
urdos_platform_error urdos_platform_file_write(urdos_platform *platform, uint16_t fid, uint32_t offset, const uint8_t *data, size_t len);

/*
 * ---- the areas of a profile and of the ISD-A (rows 1 and 3) ----
 *
 * An area is a slice of the store with no file system on it: its table a file of the platform's, as a profile's is,
 * and its pages taken at the first write that is not all 'FF' (urdos/slice.h). What it is promised is an extent, the
 * octets [0, extent) the runtime has asked for: the holes among their units are counted against the room the platform
 * can still promise (urdos_platform_room_pages, so GetEUICCInfo2's free memory as well), open or closed, enabled or not,
 * and a write inside the extent never lacks a page. Past the extent an area reads 'FF', always: a shrink wipes what it
 * gives up. Every change is made inside the platform's transaction and is kept or undone with it; an opened area is read
 * again after an abort, and one whose owner went with the abort is closed.
 *
 * Who owns which: a profile's two are named in its registry record and go with it, whoever drops the
 * profile (DeleteProfile, eUICCMemoryReset, the start's recovery of an installation that did not end,
 * a failed download); the ISD-A's two (owner URDOS_AREA_ISDA) are named in a file of the platform's
 * and no profile's deletion touches them, eUICCMemoryReset included. The default file system has none.
 */
typedef struct urdos_area {
    struct urdos_platform *platform;
    urdos_slice slice;
    uint16_t *table;
    uint16_t room;   /* units */
    uint16_t owner;  /* a slot, or URDOS_AREA_ISDA */
    uint8_t kind;    /* urdos_area_kind */
    urdos_node table_file;
    uint32_t extent; /* octets promised, from 0 */
    bool open;
} urdos_area;

/*
 * A heap's handles (the runtime's: one 16-bit cell) are coordinates in granules of URDOS_AREA_GRANULE octets
 * (urdos/area.h), so a heap's room is bounded at URDOS_AREA_HEAP_MOST octets (262,140): 0xFFFF granules. A package area
 * is addressed in octets and bounded by its table alone.
 */
#define URDOS_AREA_GRANULE 4u
#define URDOS_AREA_HEAP_MOST (0xFFFFu * URDOS_AREA_GRANULE)
/* An area's table is a file of at most 0xFFFF octets: two octets a unit. */
#define URDOS_AREA_ROOM_MOST 0x7FFFu

/*
 * An area of `room` units for `owner` (a slot that holds a profile in any state but the default file system's, or
 * URDOS_AREA_ISDA), its extent nothing: it costs its table's file, which reads 'FF' and takes pages only as it is
 * written. URDOS_PLATFORM_ERR_STATE: the owner has one of this kind, or there is no such owner. URDOS_PLATFORM_ERR_FULL:
 * no room or no node for the table, nothing changed and the transaction as it was. Inside the transaction.
 */
urdos_platform_error urdos_platform_area_create(urdos_platform *platform, uint16_t owner, urdos_area_kind kind, uint16_t room);
/* Whether the owner has an area of the kind, and its room and extent. */
bool urdos_platform_area_info(const urdos_platform *platform, uint16_t owner, urdos_area_kind kind, uint16_t *room, uint32_t *extent);
/* The area's slice made ready on `table` (an entry for each unit of its room at least). */
urdos_platform_error urdos_platform_area_open(urdos_platform *platform, uint16_t owner, urdos_area_kind kind, urdos_area *area,
                                              uint16_t *table, uint16_t entries);
void urdos_platform_area_close(urdos_area *area);
/*
 * The extent moved, inside the transaction. Growing is a promise, asked of the platform as a file system asks for a
 * body (urdos_platform_fits; an area is never promised the reserve): URDOS_PLATFORM_ERR_FULL when it cannot be made,
 * nothing changed. Shrinking wipes every octet from the new extent to the old one and gives back the pages of the units
 * wholly above the new extent. URDOS_PLATFORM_ERR_PARAMETER past the room.
 */
urdos_platform_error urdos_platform_area_extent(urdos_area *area, uint32_t extent);
/*
 * The owner's area of the kind gone, opened or not: every page it had written 'FF' whole before it is free, then its
 * table and its name. An opened area is closed. Inside the transaction.
 */
urdos_platform_error urdos_platform_area_delete(urdos_platform *platform, uint16_t owner, urdos_area_kind kind);

/*
 * An eUICCMemoryReset the storage refused, its intent still there (item MEMORY_RESET_INTENT, '65 81'), given up inside the
 * transaction of a later change to what a reset covers: the change and the end of the reset are kept together or not at
 * all, so no start deletes what a command answered as done after the refusal. True when none is left; false: the storage
 * refused, and the transaction is lost. Every function of this header that changes a profile or its record calls it. The
 * commands that change the other data a reset covers call it when their change is made: the default SM-DP+ address, the
 * immediate enabling configuration and the associated eIMs (not a package's counterValue alone, written by every package).
 */
bool urdos_platform_reset_given_up(urdos_platform *platform);

#endif
