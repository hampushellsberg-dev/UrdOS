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
 * urdos/sd_install.h: INSTALL in its every role and the parameters it is given.
 *
 * GlobalPlatform Card Specification v2.4 ("GPCS") clause 11.5 (pages 188 to 200): Table 11-41's roles of P1, the
 * data fields of Tables 11-42 to 11-47 and the parameter tags of Tables 11-48 to 11-53; the Common Implementation
 * Configuration v2.1 ("CIC") clause 5.8 (pages 50 to 63) for the status words; TS 102 226 v19 clause 8.2.1.3
 * (pages 24 to 31) for the UICC System Specific Parameters ('EA'), whose toolkit parameters and access domains
 * are read through the two parsers below; CIC v2.1 clause 3.3.1 (pages 28 to 30) for a supplementary security
 * domain made from the security domain's own load file, and the parameters ('C9') it keeps.
 */
#ifndef URDOS_SD_INSTALL_H
#define URDOS_SD_INSTALL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sd.h"
#include "urdos/sw.h"

/*
 * X(p1, NAME, built): GPCS v2.4 Table 11-41 (page 188) as CIC v2.1 clause 5.8.2.1 (page 50) lists its values, whole: the
 * seven roles and the two combinations of clause 11.5.2.1 (page 189: "A combination of the [for install] and [for make
 * selectable] options may apply. A combination of the [for load], [for install], and [for make selectable] options may
 * also apply"). Every other value of P1, and any with b8 (more INSTALL commands), is '6A86' (CIC: "If bit 8 is present
 * and command chaining is not supported, or if the value of this parameter does not otherwise belong to the above list").
 * Not built, by name: the combined Load, Install and Make Selectable process ('0E', and P2 '01' and '03' with it),
 * which CIC v2.1 clause 5.8.2.2 calls "optional and out of scope of this document" and TS 102 226 v19 clause 8.2.1.3.0
 * (page 24) does not ask for.
 */
#define URDOS_INSTALL_ROLE_TABLE(X)                     \
    X(0x02u, FOR_LOAD, true)                            \
    X(0x04u, FOR_INSTALL, true)                         \
    X(0x08u, FOR_MAKE_SELECTABLE, true)                 \
    X(0x0Cu, FOR_INSTALL_AND_MAKE_SELECTABLE, true)     \
    X(0x0Eu, FOR_LOAD_INSTALL_AND_MAKE_SELECTABLE, false) \
    X(0x10u, FOR_EXTRADITION, true)                     \
    X(0x20u, FOR_PERSONALIZATION, true)                 \
    X(0x40u, FOR_REGISTRY_UPDATE, true)

typedef enum {
#define URDOS_INSTALL_ROLE_ENUM(p1, name, built) URDOS_INSTALL_##name = (p1),
    URDOS_INSTALL_ROLE_TABLE(URDOS_INSTALL_ROLE_ENUM)
#undef URDOS_INSTALL_ROLE_ENUM
    URDOS_INSTALL_NO_ROLE = 0
} urdos_install_role;

/* The role of a P1 (b8 included), or URDOS_INSTALL_NO_ROLE; *built whether the card performs it. */
urdos_install_role urdos_install_role_of(uint8_t p1, bool *built);

/*
 * The security domain load file and module of CIC v2.1 clause 3.3.1.1 (page 28): "The AID for the installable Security
 * Domain Executable Load File (package) within the GlobalPlatform Registry is 'A0 00 00 01 51 53 50' and the Executable
 * Module AID (applet) ... is 'A0 00 00 01 51 53 50 41'".
 */
#define URDOS_SD_LOAD_FILE_AID { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u }
#define URDOS_SD_LOAD_FILE_AID_LEN 7u
#define URDOS_SD_MODULE_AID { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x41u }
#define URDOS_SD_MODULE_AID_LEN 8u

/* ---- the UICC System Specific Parameters ('EA') of an applet ---- */

/*
 * The UICC Toolkit Application specific parameters (tag '80' in 'EA'; TS 102 226 v19 clause 8.2.1.3.2.2.1, page 26),
 * as INSTALL took them: every check of clauses 8.2.1.3.2.3, 8.2.1.3.2.4 and 8.2.1.3.2.7 held. The pointers are into
 * the octets parsed. `services_given` false: the field ends before the last octet, as codings before the services
 * were added write it ("Any additional parameters shall be ignored by the card" covers the other direction).
 */
typedef struct {
    uint8_t priority;     /* '01' highest to 'FF' lowest; '00' RFU (clause 8.2.1.3.2.6) */
    uint8_t timers;       /* at most 8 */
    uint8_t text_len;     /* the most text of a menu entry */
    uint8_t menus;        /* m */
    const uint8_t *menu;  /* m pairs: position, identifier ('00' "do not care") */
    uint8_t channels;     /* at most 7 */
    uint8_t msl_len;      /* 0 or 2: Minimum SPI1 ('01') and its one octet (clause 8.2.1.3.2.4.1) */
    const uint8_t *msl;
    uint8_t tar_count;
    const uint8_t *tars;  /* tar_count values of 3 octets */
    bool services_given;
    uint8_t services;     /* at most 8 */
} urdos_install_toolkit;

/* One file system's access domain in tag '81' or '82' (clause 8.2.1.3.2.2.2, page 27); aid_len 0: the UICC file system. */
typedef struct {
    uint8_t aid_len;
    const uint8_t *aid;
    uint8_t domain_len;       /* the Access Domain: its parameter and data (clause 8.2.1.3.2.5) */
    const uint8_t *domain;
    uint8_t dap_len;          /* the Access Domain DAP, 0 when none (clause 8.2.1.3.2.5.3) */
    const uint8_t *dap;
} urdos_install_access;

typedef enum {
    URDOS_INSTALL_PARAMS_OK = 0,
    URDOS_INSTALL_PARAMS_ABSENT,      /* no such member: the applet has no toolkit resources, or no access to that file system */
    URDOS_INSTALL_PARAMS_MALFORMED,   /* a length that runs past its field, an AID or a DAP of no length the clause has */
    URDOS_INSTALL_PARAMS_REFUSED      /* well formed and refused: timers, channels, services, an item identifier, an MSL, an ADP */
} urdos_install_params_status;

/* A member ('80', 'C3', '81', '82') of the value of 'EA', each a tag, one octet of length and its value (clause 8.2.1.3.2.2). */
urdos_install_params_status urdos_install_system_member(const uint8_t *ea, size_t ea_len, uint8_t tag, const uint8_t **value, uint8_t *len);

/*
 * The toolkit parameters of an applet's 'EA' value (the `system` octets of its registry entry, urdos/applet_rt.h).
 * REFUSED for a value INSTALL refuses by clause 8.2.1.3.2.3 on its own (timers above 8, channels above 7, services
 * above 8, a menu item identifier in [128..255], priority '00', an MSL other than Minimum SPI1, TARs not a
 * multiple of 3); what depends on the card (an identifier or a TAR already taken) is INSTALL's to check.
 */
urdos_install_params_status urdos_install_toolkit_of(const uint8_t *ea, size_t ea_len, urdos_install_toolkit *out);

/*
 * The access domain an applet was given for the file system of `aid` (aid_len 0: the UICC file system),
 * from tag '81' (`admin` false: the UICC Access Application specific parameters) or '82' (the
 * Administrative ones). ABSENT: the applet has no access to that file system (clause 8.2.1.3.2.2.2:
 * "granted access rights to files only according to these UICC access parameters"). The access domain's
 * parameter is one INSTALL took (urdos/sd.h URDOS_ACCESS_DOMAIN_TABLE: '00', '02' with three octets, 'FF').
 */
urdos_install_params_status urdos_install_access_of(const uint8_t *ea, size_t ea_len, bool admin, const uint8_t *aid, uint8_t aid_len,
                                                    urdos_install_access *out);
/* The entries of an access field one after the other from *at (0 first); ABSENT past the last. */
urdos_install_params_status urdos_install_access_next(const uint8_t *field, size_t len, size_t *at, urdos_install_access *out);
/*
 * The Access Domain of the instance `instance` of `owner` (`ctx` the card, struct urdos_card *) for the
 * file system of `fs_aid` (fs_aid_len 0: the UICC's) from its UICC Access Application specific parameters
 * ('81' in its 'EA', kept with the instance by its registry entry); false when the parameters gave none
 * (no access) or there is no such instance. INSTALL took only an ADP of URDOS_ACCESS_DOMAIN_TABLE
 * (urdos_access_domain_check_of) and refused any other '6A80' (TS 102 226 v19 clause 8.2.1.3.2.5.1).
 */
bool urdos_install_access_domain(void *ctx, uint16_t owner, uint16_t instance, const uint8_t *fs_aid, uint8_t fs_aid_len, urdos_access_domain *out);

/* ---- what the card keeps of a security domain's install parameters ---- */

#define URDOS_SD_INSTALL_SCP_MAX 4u
#define URDOS_SD_INSTALL_IMPLICIT_MAX 4u
#define URDOS_SD_INSTALL_PROVIDER_MAX 16u

/*
 * The parameters a supplementary security domain was installed with, beside its record of urdos/sd.h: the 'C9' of CIC
 * v2.1 Table 3-4 (page 28) and from 'EF' the Cumulative Granted Memory (GPCS v2.4 Table 11-49 '82' and '83', clause
 * 9.8) and the Implicit Selection parameters ('CF', clause 11.1.7). A domain without one (the MNO-SD, a domain of a
 * profile package) has the defaults: "If either tag '82', '83', or '87' is not present, then the default policy shall
 * apply ... (equivalent to a value of '00')", and for the Issuer Security Domain "'82' and '87' have a value of '00' and
 * tag '83' has a value of '08'" (CIC v2.1 clause 3.3.1.3, page 30).
 */
typedef struct {
    bool kept;                     /* false: the defaults of a domain installed otherwise */
    bool explicit_personalization; /* '84': PERSONALIZED only by SET STATUS or STORE DATA (CIC v2.1 clause 3.3.2) */
    uint8_t accept_extradition[2]; /* '82': to it, of Applications [0] and of Executable Load Files [1] (Table 3-5) */
    uint8_t accept_deletion;       /* '83' */
    uint8_t accept_release[2];     /* '87': of its own to another domain */
    uint8_t scp_count;             /* '81': Secure Channel Protocol and "i", 0 to N */
    uint8_t scp[URDOS_SD_INSTALL_SCP_MAX][2];
    bool cgm_given;                /* 'EF' '83': Cumulative Granted Non-Volatile Memory, octets */
    uint32_t cgm;
    bool cgm_volatile_given;       /* 'EF' '82': Cumulative Granted Volatile Memory (DEPRECATED, GPCS v2.4 clause 9.8) */
    uint32_t cgm_volatile;
    uint8_t implicit_count;        /* 'CF' values, appended by each INSTALL that brings one (page 197) */
    uint8_t implicit[URDOS_SD_INSTALL_IMPLICIT_MAX];
    uint8_t provider_len;          /* 'B6' '5F20': "shall be stored in the GlobalPlatform Registry" (page 197) */
    uint8_t provider[URDOS_SD_INSTALL_PROVIDER_MAX];
} urdos_sd_install_params;

/*
 * The record of domain `index` (its object of urdos/fs.h URDOS_OBJECT_SD_INSTALL, variant the index): kept, or the
 * defaults (`issuer` for the MNO-SD's '83' of '08'). False only for a record that is there and does not read.
 */
bool urdos_sd_install_params_read(const urdos_fs *fs, uint8_t index, bool issuer, urdos_sd_install_params *out);
/* The record written whole (made, or written over), in the transaction that is open. */
urdos_fs_error urdos_sd_install_params_write(urdos_fs *fs, uint8_t index, const urdos_sd_install_params *p);

/*
 * For PUT KEY and STORE DATA: whether the domain goes to PERSONALIZED on its own once its keys
 * are complete (CIC v2.1 clause 3.3.2, page 30: "If tag '84' was not provided during
 * installation, then as soon as these minimum requirements are met, the Security Domain is
 * automatically transitioned to the PERSONALIZED state"). False for a domain installed with '84',
 * and for one the card did not install by INSTALL (a profile package's has its lifeCycleState).
 */
bool urdos_sd_install_auto_personalized(const urdos_fs *fs, uint8_t index);

/*
 * The Table 3-5 (CIC v2.1 page 29) rule: whether a domain whose policy octet is `policy` accepts an operation asked by
 * the domain `requester` (its index; `requester_am` whether it holds Authorized Management, `requester_isd` whether it is
 * the profile's Issuer Security Domain, `ancestor` whether it is an ancestor of the domain, `same_hierarchy` whether
 * they share a root, `dm_under_am` whether it holds Delegated Management under an ancestor with Authorized Management:
 * the b4 row). The domain that triggers the operation is the caller's to treat as accepted.
 */
bool urdos_sd_policy_accepts(uint8_t policy, bool requester_am, bool requester_isd, bool ancestor, bool same_hierarchy, bool dm_under_am);

struct urdos_card;
/*
 * For STORE DATA (A98): the domain a STORE DATA of domain `domain` (`platform`: the ISD-A) on this
 * transport and channel is for, while the personalization session an INSTALL [for personalization]
 * of a supplementary domain began holds (GPCS v2.4 clause 11.11.1; CIC v2.1 clause 5.8.8): its
 * index in *target; false with no such session. The session is ended by any INSTALL, by the STORE
 * DATA with the last block (urdos_sd_personalization_end), and by what ends a load.
 */
/*
 * A315: INSTALL [for install]'s checks for an ApplicationInstance of a PE-Application (TCA eUICC
 * Profile Package v3.4.1 clause 8.7.3), on the file system of the profile being installed and its
 * owner (core/src/sd_install.c); the status word INSTALL would answer, '9000' when every one holds.
 */
urdos_sw urdos_sd_install_instance_checks(struct urdos_card *card, urdos_fs *fs, uint16_t owner, const uint8_t *aid, uint8_t aid_len,
                                          const uint8_t privileges[3], bool selectable, const uint8_t *ea, uint16_t ea_len, const uint8_t *implicit,
                                          uint8_t implicit_count, bool quota_given, uint32_t quota);
bool urdos_sd_personalization_target(const struct urdos_card *card, uint8_t transport, uint8_t channel, uint8_t domain, bool platform,
                                     uint8_t *target);
void urdos_sd_personalization_end(struct urdos_card *card);

/*
 * Whether domain `index` of the platform's file system is a Supplementary Security Domain a SEMS script made
 * under the ISD-A (GP Amendment I v1.2 clause 7.9): a domain there that is not the ISD-A, the CASD or the record
 * of the ISD-R or of the ECASD; and how many there are. The platform takes at most URDOS_SD_PLATFORM_SSD_MAX of
 * them (budget.json "platform", its room measured by tests/test_sems_k47.c test_k52_room).
 */
#define URDOS_SD_PLATFORM_SSD_MAX 4u
bool urdos_sd_platform_ssd(const struct urdos_card *card, uint8_t index);
uint8_t urdos_sd_platform_ssds(const struct urdos_card *card);

#endif
