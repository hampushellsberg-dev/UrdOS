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
 * UrdOS: Secure Element Access Control on the card (GlobalPlatform GPD_SPE_013, "SEAC", v1.1.0.10, the library's copy):
 * the Access Rule Application Master (ARA-M) and its clients (ARA-C) as applications of a profile, the rules they hold,
 * and the Access Rule Files (ARF) of the profile's PKCS#15 application, which the ARA-M reads and consolidates.
 *
 * The card holds and answers; the device enforces (SEAC clause 2.4: "the SE Access API ...
 * shall implement an ACE"). Nothing here filters a command a device sends to an applet: the
 * rules are data the card stores, consolidates and returns (site-docs register page UX-31).
 *
 * The ARA-M is the OS's. It answers at its AID on every card, whether or not a profile installs one, and gathers
 * its rules by itself: the rules of the enabled profile's own ARA-M instance (an instance of the resident ARA load
 * file with the module's AID), of every ARA-C of that profile and of the ISD-A that is not LOCKED, and of the
 * enabled profile's Access Rule Files, always (clause 2.3, page 22: "the issuer's choice"; the issuer's source is
 * the profile). An ARA-C is any instance of the load file with another AID: SEAC names no AID for one (clause 2.1).
 *
 * Where it lives. Every application is a record of its file system (urdos/fs.h URDOS_OBJECT_ARA, variant its index: 0 the
 * profile's ARA-M instance, 1 to URDOS_ARA_APPS - 1 the ARA-Cs), its rules in pages beside it (URDOS_OBJECT_ARA_RULES,
 * variant index * URDOS_ARA_PAGES_MAX + page): a profile's on its own file system, SGP.22 v3.1 Annex C.5 (page 431): "The
 * Access Rules for the Enabled Profile SHALL be stored as part of the Profile"; the ISD-A's ARA-Cs on the platform's. A
 * profile's rules go with its file system; a disabled profile's are on no mounted file system and are neither selected
 * nor read (the same clause: "The Device SHALL NOT enforce Access Rules stored in a Disabled Profile"). Every change is
 * written inside the command's transaction of the store, so that "If an update procedure fails (e.g. due to power loss
 * or communication errors) then the ARA must keep the previous state" (SEAC clause 5, page 49).
 *
 * The pages of an application are one run of octets: its rules, each a REF-AR-DO whole (SEAC Table 6-6, tag 'E2'), one
 * after the other from octet 0, `used` octets of them (the record). A rule is normalised when it is stored: the REF-DO
 * ('E1': the AID-REF-DO, '4F' or 'C0', then the DeviceAppID-REF-DO 'C1') and the AR-DO ('E3': the APDU-AR-DO 'D0' and/or
 * the NFC-AR-DO 'D1', in that order), unknown BER-TLVs discarded (clause 5.1.1.1, page 55).
 */
#ifndef URDOS_ARA_H
#define URDOS_ARA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sw.h"

/* SEAC clause 2.1 (page 18): the ARA-M's Executable Load File, Executable Module and Application AIDs. */
#define URDOS_ARA_M_ELF_AID { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu }
#define URDOS_ARA_M_ELF_AID_LEN 8u
#define URDOS_ARA_M_AID { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x00u }
#define URDOS_ARA_M_AID_LEN 9u
/* SEAC clause 7.1.2 (page 75): the PKCS#15 application's AID. */
#define URDOS_ARA_PKCS15_AID { 0xA0u, 0x00u, 0x00u, 0x00u, 0x63u, 0x50u, 0x4Bu, 0x43u, 0x53u, 0x2Du, 0x31u, 0x35u }
#define URDOS_ARA_PKCS15_AID_LEN 12u

/* The applications of a profile: the ARA-M at index 0, ARA-Cs at 1 and up. */
#define URDOS_ARA_APPS 8u
#define URDOS_ARA_M 0u
#define URDOS_ARA_AID_MIN 5u
#define URDOS_ARA_AID_MAX 16u
/* The pages of an application's rules: each an object of the most an object holds (urdos/fs.h URDOS_OBJECT_SIZE_MAX). */
#define URDOS_ARA_PAGE 255u
#define URDOS_ARA_PAGES_MAX 8u
#define URDOS_ARA_PAGES_DEFAULT 4u
/* The longest REF-AR-DO the card takes, tag and length included (SEAC clause 5.1.1.1: one per Command-Store-REF-AR-DO). */
#define URDOS_ARA_RULE_MAX 512u
/* The scratch a walk needs: a rule read, a rule built, the APDU filters of a GET DATA [Specific] merged. */
#define URDOS_ARA_SCRATCH (3u * URDOS_ARA_RULE_MAX)
/* SEAC Table 4-4: "RefreshTag is an 8-byte random number". */
#define URDOS_ARA_TAG_LEN 8u
/* SEAC Table 6-12: the Device Interface version of this document, v1.2.0. */
#define URDOS_ARA_VERSION_MAJOR 0x01u
#define URDOS_ARA_VERSION_MINOR 0x02u
#define URDOS_ARA_VERSION_PATCH 0x00u

/* The two kinds (SEAC clauses 2.1 and 2.2). */
#define URDOS_ARA_KIND_M 0x01u
#define URDOS_ARA_KIND_C 0x02u

/* GPCS v2.4 Table 11-4: an Application's life cycle, INSTALLED '03', SELECTABLE '07'; b8 LOCKED. */
#define URDOS_ARA_INSTALLED 0x03u
#define URDOS_ARA_SELECTABLE 0x07u
#define URDOS_ARA_LOCKED_BIT 0x80u

/*
 * The record of an application, URDOS_ARA_RECORD octets on the MF of its file
 * system: the profile's, or for an ARA-C of the ISD-A the platform's. Octets 26
 * to 41 and three bits of the flags are unused: they are written 0 and read over.
 */
#define URDOS_ARA_RECORD 48u
typedef struct {
    uint8_t kind;          /* URDOS_ARA_KIND_* */
    uint8_t life_cycle;    /* GPCS v2.4 Table 11-4 */
    uint8_t sd;            /* the associated security domain, its index in urdos/sd.h on the same file system */
    uint8_t privileges[3]; /* GPCS v2.4 Tables 11-7 to 11-9 */
    uint8_t pages;         /* 1 to URDOS_ARA_PAGES_MAX */
    bool registered;       /* an ARA-C: registered to the ARA-M (SEAC clause 2.2.2; every ARA-C is) */
    uint8_t aid_len;
    uint8_t aid[URDOS_ARA_AID_MAX];
    uint16_t used;         /* octets of rules in the pages */
} urdos_ara;

/*
 * An application's index in the calls below: 0 to URDOS_ARA_APPS - 1 on the enabled profile's
 * file system (env.fs), and with URDOS_ARA_ON_PLATFORM added an ARA-C of the ISD-A on the
 * platform's (env.platform). The ISD-A has no ARA-M of its own: the OS's answers for it.
 */
#define URDOS_ARA_ON_PLATFORM 0x80u

/* A new application's own values; `pages` 0 takes URDOS_ARA_PAGES_DEFAULT; `platform` an ARA-C of the ISD-A. */
typedef struct {
    uint8_t kind;
    uint8_t aid_len;
    uint8_t aid[URDOS_ARA_AID_MAX];
    uint8_t sd;
    uint8_t life_cycle;
    uint8_t privileges[3];
    uint8_t pages;
    bool platform;
} urdos_ara_spec;

/*
 * The OS ARA-M's refresh tag (SEAC Table 4-4: "an attribute (8-byte random number) of the ARA-M"), in
 * the card's RAM (urdos_ara_ram.tag): drawn at its first use after a power-up or a change of profile,
 * and drawn again when the digest of the consolidated set moves or Command-Update-Refresh-Tag-DO asks.
 */
typedef struct {
    bool set;
    bool stale;          /* Command-Update-Refresh-Tag-DO: the next use draws another */
    uint8_t value[URDOS_ARA_TAG_LEN];
    uint64_t digest;     /* the set's digest when `value` was drawn */
} urdos_ara_tag;

/*
 * Where an application's records are and where a new refresh tag comes from: the card's random numbers inside a command
 * (urdos_card_random), or none (the image tool, the package interpreter), which never draws a tag.
 */
typedef struct {
    urdos_fs *fs;          /* the enabled profile's file system (or the profile being installed); NULL for none */
    urdos_fs *platform;    /* the platform's, where the ISD-A's ARA-Cs are; NULL for a card without one */
    bool (*random)(void *ctx, uint8_t *out, size_t len);
    void *ctx;
    /* A scratch buffer of URDOS_ARA_SCRATCH octets the caller gives (the card's RAM, or the image tool's). */
    uint8_t *scratch;
    /* The OS ARA-M's refresh tag (the card's RAM); NULL where none is answered. */
    urdos_ara_tag *tag;
} urdos_ara_env;

/* The application at an index of one file system (no URDOS_ARA_ON_PLATFORM); false for a free index or a record that does not read. */
bool urdos_ara_read(const urdos_fs *fs, uint8_t index, urdos_ara *out);
/* The index on one file system of the application whose AID is `aid` whole; false for none. */
bool urdos_ara_find(const urdos_fs *fs, const uint8_t *aid, size_t aid_len, uint8_t *index);
/* The same through an env: an index as the calls below take it (URDOS_ARA_ON_PLATFORM for the ISD-A's), the profile's first. */
bool urdos_ara_read_at(const urdos_ara_env *env, uint8_t index, urdos_ara *out);
bool urdos_ara_locate(const urdos_ara_env *env, const uint8_t *aid, size_t aid_len, uint8_t *index);
/* Whether an AID is the OS ARA-M's or an application's of either file system (an AID that no other application may take). */
bool urdos_ara_aid_taken(const urdos_ara_env *env, const uint8_t *aid, size_t aid_len);
/*
 * A new application: the profile's ARA-M instance at index 0 (its AID that of SEAC clause 2.1, page 18), an
 * ARA-C at the first free index after it, on the profile's file system or (spec.platform) the platform's.
 * `sd` names a domain of that file system. An ARA-C is registered from its creation: the OS ARA-M finds it
 * by itself. '6A 80' for values out of range or an ARA-M on the platform, '6A 89' for an AID taken or a
 * second ARA-M, '6A 84' when the file system has no room, '6A 88' for a domain that is not there.
 */
urdos_sw urdos_ara_create(const urdos_ara_env *env, const urdos_ara_spec *spec, uint8_t *index);
/* An application gone with its rules (SEAC clause 2.2.1: "If an ARA-C is deleted ... all the rules stored to that ARA-C
 * will be deleted"); the OS ARA-M's tag moves at its next use when rules left the set. */
urdos_sw urdos_ara_delete(const urdos_ara_env *env, uint8_t index);
/* The life cycle state written (GPCS v2.4 SET STATUS, LOCK and UNLOCK: b8). The tag moves when an application's rules
 * enter or leave the consolidated set (clause 2.2.1: "the ARA-M shall ignore all rules stored to that ARA-C"). */
urdos_sw urdos_ara_set_life_cycle(const urdos_ara_env *env, uint8_t index, uint8_t life_cycle);

/*
 * The Command Message Data Objects of SEAC clause 5.1.1.1 that change something, each on the value of its tag, whole:
 * Command-Store-REF-AR-DO ('F0': a REF-AR-DO), Command-Delete ('F1'), Command-Update-Refresh-Tag-DO ('F2', empty) and
 * Command-Register-Client-AIDs-DO ('F7'). Their status words are those of Table 5-15.
 */
urdos_sw urdos_ara_store_rule(const urdos_ara_env *env, uint8_t index, const uint8_t *ref_ar_do, size_t len);
urdos_sw urdos_ara_delete_rules(const urdos_ara_env *env, uint8_t index, const uint8_t *value, size_t len);
urdos_sw urdos_ara_update_tag(const urdos_ara_env *env);
urdos_sw urdos_ara_register(const urdos_ara_env *env, const uint8_t *value, size_t len);

/*
 * Command-Update-Refresh-Tag-DO (Table 5-6) asks for another tag; Command-Register-Client-AIDs-DO (Table 5-7) marks the
 * ARA-Cs it names registered, which every ARA-C is from its creation.
 *
 * The data objects of a response, read from an offset on (SEAC clauses 4.1.1.1 and 5.1.2.1: the first block carries the
 * tag and the full length, a Next "only the next bytes"). Every source is walked again at each read, never kept in RAM.
 */
typedef enum {
    URDOS_ARA_ALL = 1,      /* 'FF 40': every rule of the SE: the profile's ARA-M instance's, the ARA-Cs', the ARF's */
    URDOS_ARA_OWN,          /* 'FF 40': the rules of one application (Command-Get) */
    URDOS_ARA_SPECIFIC,     /* 'FF 50': the AR-DO for one REF-DO, conflicts resolved (clauses 3.4.1 and 4.2.3) */
    URDOS_ARA_CLIENTS,      /* 'FF 70': the registered ARA-Cs (Table 5-13), the profile's and the ISD-A's */
    URDOS_ARA_CONFIGS       /* 'FF 7F': the ACEs' configurations (Table 5-14), given by the caller */
} urdos_ara_what;

typedef struct {
    urdos_ara_what what;
    uint8_t app;               /* URDOS_ARA_OWN */
    bool sha256;               /* false: rules with a SHA-256 DeviceAppID left out (clause 4.4.1.4, an ACE below v1.2) */
    bool dodf2;                /* true: the ARF's DODF(2) read too (page 76, an ACE of v1.2 or later) */
    const uint8_t *ref_do;     /* URDOS_ARA_SPECIFIC: the REF-DO's value */
    size_t ref_do_len;
    const uint8_t *configs;    /* URDOS_ARA_CONFIGS: the Device-Config-DOs, whole */
    size_t configs_len;
} urdos_ara_query;

/*
 * The response's length, header included, and `len` octets of it from `offset` (fewer at its end: *got). '69 85' when
 * the ARF cannot be parsed (SEAC clause 7.3: "parsing error cases, which should lead to denying access to the whole
 * Secure Element"), '6A 88' for a SPECIFIC with no rule (clause 4.1.2.2), '6A 80' for a REF-DO that is no REF-DO.
 */
urdos_sw urdos_ara_response(const urdos_ara_env *env, const urdos_ara_query *q, uint32_t offset, uint8_t *out, uint16_t len,
                            uint16_t *got, uint32_t *total);

/*
 * The OS ARA-M's refresh tag for 'DF 20' (Table 4-4): drawn when unset or stale, and drawn again when the digest of the
 * consolidated set (every rule the ARA-M answers, the ARF's included) differs from the one it was drawn for (SEAC clause
 * 4.1.2.1: "newly generated when the ARA-M detects an update of access control data in the Secure Element"), so that a
 * STORE DATA, a deletion, a lock and an RFM update of the ARF all move it. '69 85' when no tag can be drawn (no random
 * numbers, or no tag in the env).
 */
urdos_sw urdos_ara_refresh_tag(const urdos_ara_env *env, uint8_t tag[URDOS_ARA_TAG_LEN]);

/*
 * The parsing of the DOs (core/src/ara_do.c), no file system in it. A REF-AR-DO normalised into `out` (cap octets):
 * '90 00', '63 82' when unknown BER-TLVs were discarded, '6A 80' for a rule that is no REF-AR-DO of Table 6-6 or lacks
 * a required data object, '6A 84' when it does not fit.
 */
urdos_sw urdos_ara_rule_normalise(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* A REF-DO's value ('E1' value) checked: an AID-REF-DO then a DeviceAppID-REF-DO, nothing else. */
bool urdos_ara_ref_do_valid(const uint8_t *value, size_t len);
/* The parts of a normalised REF-AR-DO: its REF-DO value, its APDU-AR-DO and NFC-AR-DO (each with tag and length, 0 when absent). */
typedef struct {
    const uint8_t *ref;
    size_t ref_len;
    const uint8_t *aid_ref; /* the AID-REF-DO whole */
    size_t aid_ref_len;
    const uint8_t *dev_ref; /* the DeviceAppID-REF-DO whole */
    size_t dev_ref_len;
    const uint8_t *apdu;    /* the APDU-AR-DO whole */
    size_t apdu_len;
    const uint8_t *nfc;     /* the NFC-AR-DO whole */
    size_t nfc_len;
} urdos_ara_parts;
bool urdos_ara_rule_parts(const uint8_t *rule, size_t len, urdos_ara_parts *parts);
/* A REF-AR-DO built from its parts into `out`; its length, 0 when it does not fit `cap`. */
size_t urdos_ara_rule_build(const uint8_t *aid_ref, size_t aid_ref_len, const uint8_t *dev_ref, size_t dev_ref_len, const uint8_t *apdu,
                            size_t apdu_len, const uint8_t *nfc, size_t nfc_len, uint8_t *out, size_t cap);
/* A BER-TLV length (X.690 clause 8.1.3, definite form, at most two octets after '82') into `out`: its octets. */
size_t urdos_ara_length(size_t len, uint8_t *out);

/*
 * The card's RAM for its access rule applications (urdos_card.ara, core/src/ara.c), cleared at a reset and at a power-up
 * (SEAC Table 5-14: the configurations of the ACEs "since the last Secure Element power up").
 */
#define URDOS_ARA_CHANNELS 20u /* urdos/card.h URDOS_CHANNELS_MAX */
#define URDOS_ARA_CONFIGS_MAX 5u /* SEAC page 62: "A maximum of five Device-Config-DOs can be returned" */
#define URDOS_ARA_REF_DO_MAX 54u
typedef struct {
    bool fresh;          /* the ARA-M was selected and no command came since (SEAC clause 4.4: [Config] "right after the SELECT") */
    bool told;           /* the ACE on this channel sent its Device-Config-DO */
    uint8_t version[3];  /* the Device Interface version of that ACE; 1.0.0 when it sent none (clause 4.4.1.2) */
    uint8_t mode;        /* the retrieval under way: 0 none, URDOS_ARA_ALL or URDOS_ARA_SPECIFIC */
    uint8_t tag[URDOS_ARA_TAG_LEN]; /* the refresh tag when it began (clause 4.1.2.2, "Concurrency") */
    uint32_t offset;     /* the octets of the response already sent */
    uint32_t total;
    /* The last part of a retrieval, shorter than its Le: T = 0 answers '6C XX' and the header comes again with P3 XX. */
    uint8_t again_mode;
    uint16_t again_len;
    uint32_t again_offset;
} urdos_ara_channel;

typedef struct {
    bool active;         /* a STORE DATA session of an ARA goes on (SEAC clause 5.1.1) */
    uint8_t transport;   /* its interface: urdos_sd_transport */
    uint8_t app;         /* the ARA's index */
    /* A Command-Store-REF-AR-DO over several commands (page 54), with Block-DO over several sessions (page 74). */
    bool storing;
    uint8_t store_tag;   /* 'F0', or 'F7' (Table 5-7: its value "can follow in subsequent STORE DATA commands" too) */
    bool store_block;
    uint16_t store_total;
    uint16_t store_got;
    uint16_t store_last_offset;
    uint16_t store_last_len;
    /* A retrieval by Command-Get, Command-Get-All, Command-Get-Client-AIDs-DO or Command-Get-Device-Config-DO and Command-Get-Next. */
    uint8_t get_what;    /* urdos_ara_what, 0 for none */
    uint8_t get_app;
    bool get_block;
    uint32_t get_offset;
    uint32_t get_total;
    uint32_t get_last_offset;
    uint8_t get_tag[URDOS_ARA_TAG_LEN];
    uint8_t rule[URDOS_ARA_RULE_MAX];
} urdos_ara_remote;

typedef struct {
    urdos_ara_channel channel[URDOS_ARA_CHANNELS];
    /* The configurations of the ACEs that accessed the ARA-M, each once (Table 5-14). */
    uint8_t configs[URDOS_ARA_CONFIGS_MAX][3];
    uint8_t config_count;
    /* The REF-DO of the last GET DATA [Specific], for its [Next]: one at a time, on `specific_channel`. */
    uint8_t specific_channel;
    uint8_t specific_len;
    uint8_t specific[URDOS_ARA_REF_DO_MAX];
    urdos_ara_remote remote;
    /* The OS ARA-M's refresh tag. */
    urdos_ara_tag tag;
    uint8_t scratch[URDOS_ARA_SCRATCH];
} urdos_ara_ram;

/*
 * The ARF of the profile (SEAC chapter 7) walked: each of its rules as a REF-AR-DO of Table 6-6, its defaults written out
 * as Table 7-4 and Annex G Table G-2 read them (an ACE reads 'FF 40' with Table G-1). `emit` takes each, in the order of
 * the ODF, the ACRF and the ACCF; false from it stops the walk. URDOS_ARA_ARF_NONE when the profile has no ARF (clause
 * 7.3, "no access rules"), URDOS_ARA_ARF_ERROR when it has one that does not parse (clauses 7.3 and 7.4), with *digest
 * a CRC-64 over every ACMF's refresh tag and every rule, which moves when an RFM update changes the files. `dodf2`: the
 * rules of DODF(2) emitted as well as DODF(1)'s, for an ACE of v1.2 or later (page 76); its files are walked either way.
 */
typedef enum {
    URDOS_ARA_ARF_NONE = 0,
    URDOS_ARA_ARF_OK,
    URDOS_ARA_ARF_ERROR
} urdos_ara_arf;
urdos_ara_arf urdos_ara_arf_walk(const urdos_fs *fs, uint8_t *scratch, bool (*emit)(void *ctx, const uint8_t *rule, size_t len), void *ctx,
                                 bool dodf2, uint64_t *digest);

#endif
