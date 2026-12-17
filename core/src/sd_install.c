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
 * UrdOS: INSTALL in every role of GlobalPlatform Card Specification v2.4 ("GPCS") Table
 * 11-41, written once against urdos_sd_call for both transports (TS 102 226 v19 Table 8.1).
 *
 * The processes are GPCS clauses 9.3.6 (installation, pages 112 and 113), 9.3.7 (make selectable, pages 114 and 115),
 * 9.4.1 (extradition) and 9.4.2 (registry update), the commands clause 11.5 (pages 188 to 200), the status words the
 * Common Implementation Configuration v2.1 ("CIC") gives in clause 5.8 (pages 50 to 63), the domains' policies CIC
 * clause 3.3 (pages 28 to 31), the privileges the UICC Configuration v2.0 ("UICC-C") clause 3.1.1 (pages 10 to 12) and
 * SGP.02 v4.3 Table 233, the UICC System Specific Parameters TS 102 226 v19 clause 8.2.1.3.2
 * (pages 24 to 31).
 *
 * Two kinds of thing are installed. A supplementary security domain from the security domain load file of CIC clause
 * 3.3.1.1 (UICC-C clause 3.1.3, page 16: "The implementation shall support the creation of Supplementary Security
 * Domains"): a record of urdos/sd.h on the domain's file system and its install parameters beside it
 * (urdos/sd_install.h). An applet from an Executable Module of the owner's registry: everything checked here, then
 * the applet runtime's urdos_applet_rt_install (urdos/applet_rt.h), which keeps the instance and its registry entry.
 *
 * Every refusal comes before the first write; a write the storage refuses after another dooms the transaction, so an
 * INSTALL is whole or nothing ("All modifications requested in the INSTALL [for registry update] command data field ...
 * shall either all succeed or no update shall occur", page 194).
 *
 * Built: Delegated Management with its tokens and receipts, and the chaining of INSTALL commands (P1 b8,
 * CIC clause 5.8.2.1: optional without RSA tokens; core/src/sd_chain.c). Not built, each by name: the
 * combined Load, Install and Make Selectable process (P2 '01' and '03', CIC clause 5.8.2.2: "optional
 * and out of scope"); the Restrict Parameter 'D9' ("If the Restrict Parameter is present and the card
 * does not implement the option the card shall reject the command", page 199); Global Service Parameters
 * 'CB' (CIC clause 5.8.4.5: "If it is present and not supported, a response of '6A80'"); the update of
 * privileges by [for registry update] (CIC clause 5.8.9: "If the update of privileges is not supported
 * and the Privileges field is present, then the command shall be rejected with a response of '6A80'").
 */
#include <string.h>

#include "urdos/elf_upgrade.h"
#include "casd.h"
#include "sd_chain.h"
#include "sd_load.h"
#include "token.h"
#include "sd_metadata.h"
#include "ara_card.h"
#include "ara_install.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/ecasd.h"
#include "urdos/applet_rt.h"
#include "urdos/mask.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/rfm.h"
#include "urdos/scp03.h"
#include "urdos/ota_counter.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/sd_isdr.h"
#include "urdos/scp81.h"
#include "urdos/scp82.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

#define MNO_SD 0u
#define AID_MIN 5u
#define AID_MAX 16u
#define P2_NO_INFORMATION 0x00u
/* GPCS v2.4 Table 11-4 (an Application) and Table 11-5 (a domain): INSTALLED, SELECTABLE; b8 LOCKED. */
#define LCS_INSTALLED 0x03u
#define LCS_SELECTABLE 0x07u
#define LCS_LOCKED_BIT 0x80u
/* The rooms a load gives an area it makes (core/src/sd_load.c): what a quota is held to when the owner has none yet. */
#define PACKAGE_ROOM URDOS_LOAD_FILE_AREA_ROOM
#define HEAP_ROOM 256u
/* The most an instance's install parameters are, as the applet runtime gives them to it: 127 octets. */
#define BARRAY_MAX 127u

/* The tags of Tables 11-49 to 11-52 and CIC v2.1 Table 3-4, as urdos/package.h writes them. */
#define DER_APPLICATION 0x40u
#define DER_PRIVATE_CONSTRUCTED 0xE0u
#define T(form, number) URDOS_DER_TAG((form), (number))
#define TAG_APPLICATION_SPECIFIC T(URDOS_DER_PRIVATE, 9u)        /* 'C9' */
#define TAG_SYSTEM_SPECIFIC T(DER_PRIVATE_CONSTRUCTED, 15u)      /* 'EF' */
#define TAG_UICC_SYSTEM T(DER_PRIVATE_CONSTRUCTED, 10u)          /* 'EA' */
#define TAG_CONTROL_REFERENCE T(URDOS_DER_CONTEXT_CONSTRUCTED, 22u) /* 'B6' */
#define TAG_VOLATILE_QUOTA T(URDOS_DER_PRIVATE, 7u)              /* 'C7' */
#define TAG_QUOTA T(URDOS_DER_PRIVATE, 8u)                       /* 'C8' */
#define TAG_GLOBAL_SERVICE T(URDOS_DER_PRIVATE, 11u)             /* 'CB' */
#define TAG_VOLATILE_RESERVED T(URDOS_DER_PRIVATE, 23u)          /* 'D7' */
#define TAG_RESERVED T(URDOS_DER_PRIVATE, 24u)                   /* 'D8' */
#define TAG_CGM_VOLATILE T(URDOS_DER_CONTEXT, 2u)                /* '82' */
#define TAG_CGM T(URDOS_DER_CONTEXT, 3u)                         /* '83' */
#define TAG_SIM_TOOLKIT T(URDOS_DER_PRIVATE, 10u)                /* 'CA' */
#define TAG_IMPLICIT T(URDOS_DER_PRIVATE, 15u)                   /* 'CF' */
#define TAG_RESTRICT T(URDOS_DER_PRIVATE, 25u)                   /* 'D9' */
/* GPC Amendment C v1.3 Table 11-2 (page 109): the contactless members of 'EF'. */
#define TAG_CL_PROTOCOL T(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)      /* 'A0' Contactless Protocol Parameters */
#define TAG_CL_USER T(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)          /* 'A1' User Interaction Parameters */
#define TAG_CL_ETSI T(URDOS_DER_CONTEXT_CONSTRUCTED, 16u)         /* 'B0' TS 102 226's Additional Contactless Parameters */
#define TAG_TV_ID_NUMBER T(DER_APPLICATION, 2u)                  /* '42' */
#define TAG_TV_IMAGE_NUMBER T(DER_APPLICATION, 5u)               /* '45' */
#define TAG_PROVIDER_ID T(DER_APPLICATION, 32u)                  /* '5F20' */
#define TAG_TOKEN_ID T(URDOS_DER_CONTEXT, 19u)                   /* '93' */
#define TAG_SD_SCP T(URDOS_DER_CONTEXT, 1u)                      /* CIC Table 3-4 '81' */
#define TAG_SD_ACCEPT_EXTRADITION T(URDOS_DER_CONTEXT, 2u)       /* '82' */
#define TAG_SD_ACCEPT_DELETION T(URDOS_DER_CONTEXT, 3u)          /* '83' */
#define TAG_SD_EXPLICIT_PERSONALIZATION T(URDOS_DER_CONTEXT, 4u) /* '84' */
#define TAG_SD_CASD_CAPABILITY T(URDOS_DER_CONTEXT, 6u)          /* '86' */
#define TAG_SD_ACCEPT_RELEASE T(URDOS_DER_CONTEXT, 7u)           /* '87' */
/* The members of 'EA' (TS 102 226 v19 clause 8.2.1.3.2.2): a tag, one octet of length, the value. */
#define EA_TOOLKIT 0x80u
#define EA_TOOLKIT_DAP 0xC3u
#define EA_ACCESS 0x81u
#define EA_ADMIN_ACCESS 0x82u

/* TS 102 226 v19 clause 8.2.1.3.2.3 (page 28) and TS 102 223 v18.3 by it: timers, channels, services. */
#define TIMERS_MAX 8u
#define CHANNELS_MAX 7u
#define SERVICES_MAX 8u
/* "[128...255] under the control of the toolkit framework". */
#define ITEM_FRAMEWORK_FIRST 128u
/* GPCS v2.4 Table 11-15 (page 165): b8 contactless, b7 contact, b6 RFU, b5 to b1 the logical channel (0 to 19). */
#define CF_CONTACTLESS 0x80u
#define CF_CONTACT 0x40u
#define CF_RFU 0x20u
#define CF_CHANNEL 0x1Fu
#define CF_CHANNEL_MAX 19u
/* The issuer domain's DAP key (TS 102 226 v19 clauses 8.2.1.3.2.2.3 and 8.2.1.3.2.5.3): identifier '02' of version '11'. */
#define DAP_KEY_INDEX 1u
/* Table 3-5 (CIC v2.1 page 29): b3 to b1 RFU. */
#define POLICY_RFU 0x07u
/* The record of urdos/sd_install.h, URDOS_OBJECT_SD_INSTALL: its octets. */
#define RECORD_SIZE 45u

/* ---- Table 11-41 ---- */

urdos_install_role urdos_install_role_of(uint8_t p1, bool *built)
{
    *built = false;
#define ROW(value, name, done)        \
    if (p1 == (value)) {              \
        *built = (done);              \
        return URDOS_INSTALL_##name;  \
    }
    URDOS_INSTALL_ROLE_TABLE(ROW)
#undef ROW
    return URDOS_INSTALL_NO_ROLE;
}

/* ---- the hierarchy (GPCS v2.4 clause 7.2) and the policies of CIC v2.1 Table 3-5 ---- */

uint8_t urdos_sd_root_of(const urdos_fs *fs, uint8_t index)
{
    urdos_sd sd;
    uint8_t at = index;
    unsigned n;

    for (n = 0u; n < URDOS_SD_MAX; n++) {
        if (!urdos_sd_read(fs, at, &sd) || sd.associated == at) {
            return at;
        }
        at = sd.associated;
    }
    return at;
}

bool urdos_sd_is_ancestor(const urdos_fs *fs, uint8_t a, uint8_t d)
{
    urdos_sd sd;
    uint8_t at = d;
    unsigned n;

    for (n = 0u; n < URDOS_SD_MAX; n++) {
        if (!urdos_sd_read(fs, at, &sd) || sd.associated == at) {
            return false;
        }
        at = sd.associated;
        if (at == a) {
            return true;
        }
    }
    return false;
}

bool urdos_sd_policy_accepts(uint8_t policy, bool requester_am, bool requester_isd, bool ancestor, bool same_hierarchy, bool dm_under_am)
{
    bool b8 = (policy & 0x80u) != 0u;
    bool b7 = (policy & 0x40u) != 0u;
    bool b6 = (policy & 0x20u) != 0u;
    bool b5 = (policy & 0x10u) != 0u;
    /*
     * "- - - - 1: SD accepts the operation from any SD with DM privilege under an ancestor SD with AM
     * privilege". Delegated Management is supported, so the row is taken; "the bit field may be
     * encoded such that multiple rules apply": it stands beside whichever of the rows above b4 holds.
     */
    bool b4 = (policy & 0x08u) != 0u && dm_under_am;

    /* "1 1 1 1 -: SD accepts the operation from every SD with AM privilege on the Card." */
    if (b8 && b7 && b6 && b5) {
        return requester_am || b4;
    }
    /* Every other row has b5 '0'. */
    if (b5) {
        return b4;
    }
    return (b8 && !b7 && ancestor && requester_am) || (b8 && b7 && same_hierarchy && requester_am) || (b6 && requester_isd) || b4;
}

/*
 * The requester of Table 3-5's b4 row: it holds Delegated Management and a domain with Authorized Management is
 * its ancestor and the policy owner's ancestor, or the owner itself ("under an ancestor SD with AM privilege" read
 * of the owner's line). Bounded by the domains.
 */
static bool dm_under_am(const urdos_fs *fs, uint8_t owner_index, uint8_t requester, const urdos_sd *r)
{
    uint8_t a;
    urdos_sd sd;

    if (!urdos_privilege_held(r->privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        return false;
    }
    for (a = 0u; a < URDOS_SD_MAX; a++) {
        if (a != requester && urdos_sd_is_ancestor(fs, a, requester) && (a == owner_index || urdos_sd_is_ancestor(fs, a, owner_index)) &&
            urdos_sd_read(fs, a, &sd) && urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT)) {
            return true;
        }
    }
    return false;
}

bool urdos_sd_accepts(const urdos_fs *fs, bool platform, uint8_t owner_index, uint8_t requester, uint8_t policy)
{
    urdos_sd r;

    /* Table 3-5: "except if the SD is the one triggering the operation". */
    if (owner_index == requester) {
        return true;
    }
    if (!urdos_sd_read(fs, requester, &r)) {
        return false;
    }
    return urdos_sd_policy_accepts(policy, urdos_privilege_held(r.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT),
                                   !platform && requester == MNO_SD, urdos_sd_is_ancestor(fs, requester, owner_index),
                                   urdos_sd_root_of(fs, requester) == urdos_sd_root_of(fs, owner_index), dm_under_am(fs, owner_index, requester, &r));
}

/* ---- the install parameters a domain keeps ---- */

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void params_raw(const urdos_sd_install_params *p, uint8_t raw[RECORD_SIZE])
{
    memset(raw, 0, RECORD_SIZE);
    raw[0] = (uint8_t)(0x01u | (p->explicit_personalization ? 0x02u : 0u) | (p->cgm_given ? 0x04u : 0u) | (p->cgm_volatile_given ? 0x08u : 0u));
    raw[1] = p->accept_extradition[0];
    raw[2] = p->accept_extradition[1];
    raw[3] = p->accept_deletion;
    raw[4] = p->accept_release[0];
    raw[5] = p->accept_release[1];
    raw[6] = p->scp_count;
    memcpy(&raw[7], p->scp, sizeof(p->scp));
    put32(&raw[15], p->cgm);
    put32(&raw[19], p->cgm_volatile);
    raw[23] = p->implicit_count;
    memcpy(&raw[24], p->implicit, sizeof(p->implicit));
    raw[28] = p->provider_len;
    memcpy(&raw[29], p->provider, sizeof(p->provider));
}

bool urdos_sd_install_params_read(const urdos_fs *fs, uint8_t index, bool issuer, urdos_sd_install_params *out)
{
    urdos_object object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_INSTALL, urdos_fs_mf(fs), index);
    urdos_object_info info;
    uint8_t raw[RECORD_SIZE];

    memset(out, 0, sizeof(*out));
    if (object == URDOS_OBJECT_NONE) {
        /* CIC v2.1 page 30: the ISD's '83' is '08'; every other policy '00'. */
        out->accept_deletion = issuer ? 0x08u : 0x00u;
        return true;
    }
    if (!urdos_fs_object_info(fs, object, &info) || info.size != RECORD_SIZE || !urdos_fs_object_read(fs, object, raw, RECORD_SIZE) ||
        (raw[0] & 0x01u) == 0u || raw[6] > URDOS_SD_INSTALL_SCP_MAX || raw[23] > URDOS_SD_INSTALL_IMPLICIT_MAX ||
        raw[28] > URDOS_SD_INSTALL_PROVIDER_MAX) {
        return false;
    }
    out->kept = true;
    out->explicit_personalization = (raw[0] & 0x02u) != 0u;
    out->cgm_given = (raw[0] & 0x04u) != 0u;
    out->cgm_volatile_given = (raw[0] & 0x08u) != 0u;
    out->accept_extradition[0] = raw[1];
    out->accept_extradition[1] = raw[2];
    out->accept_deletion = raw[3];
    out->accept_release[0] = raw[4];
    out->accept_release[1] = raw[5];
    out->scp_count = raw[6];
    memcpy(out->scp, &raw[7], sizeof(out->scp));
    out->cgm = get32(&raw[15]);
    out->cgm_volatile = get32(&raw[19]);
    out->implicit_count = raw[23];
    memcpy(out->implicit, &raw[24], sizeof(out->implicit));
    out->provider_len = raw[28];
    memcpy(out->provider, &raw[29], sizeof(out->provider));
    return true;
}

/* The record written: made when the domain has none, else written over. */
static urdos_fs_error params_write(urdos_fs *fs, uint8_t index, const urdos_sd_install_params *p);

urdos_fs_error urdos_sd_install_params_write(urdos_fs *fs, uint8_t index, const urdos_sd_install_params *p)
{
    return params_write(fs, index, p);
}

static urdos_fs_error params_write(urdos_fs *fs, uint8_t index, const urdos_sd_install_params *p)
{
    urdos_object object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_INSTALL, urdos_fs_mf(fs), index);
    urdos_object_info info;
    uint8_t raw[RECORD_SIZE];

    params_raw(p, raw);
    if (object != URDOS_OBJECT_NONE) {
        return urdos_fs_object_write(fs, object, 0u, raw, RECORD_SIZE) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
    }
    info.kind = URDOS_OBJECT_SD_INSTALL;
    info.variant = index;
    info.options = 0u;
    info.owner = urdos_fs_mf(fs);
    info.size = RECORD_SIZE;
    return urdos_fs_object_create(fs, &info, raw);
}

bool urdos_sd_install_auto_personalized(const urdos_fs *fs, uint8_t index)
{
    urdos_sd_install_params p;

    return urdos_sd_install_params_read(fs, index, false, &p) && p.kept && !p.explicit_personalization;
}

/* ---- the UICC System Specific Parameters ('EA') ---- */

urdos_install_params_status urdos_install_system_member(const uint8_t *ea, size_t ea_len, uint8_t tag, const uint8_t **value, uint8_t *len)
{
    size_t at = 0u;

    while (ea != NULL && at < ea_len) {
        uint8_t t = ea[at];
        uint8_t n;

        if (ea_len - at < 2u) {
            return URDOS_INSTALL_PARAMS_MALFORMED;
        }
        n = ea[at + 1u];
        if ((size_t)n > ea_len - at - 2u) {
            return URDOS_INSTALL_PARAMS_MALFORMED;
        }
        if (t == tag) {
            *value = &ea[at + 2u];
            *len = n;
            return URDOS_INSTALL_PARAMS_OK;
        }
        at += 2u + n;
    }
    return URDOS_INSTALL_PARAMS_ABSENT;
}

/* The toolkit field of clause 8.2.1.3.2.2.1 itself. */
static urdos_install_params_status toolkit_read(const uint8_t *p, size_t len, urdos_install_toolkit *out)
{
    size_t at;
    uint8_t i;

    memset(out, 0, sizeof(*out));
    /* Priority, timers, text length, m, 2m octets, channels, the MSL's length, the TARs' length: at least 7 octets with m = 0. */
    if (p == NULL || len < 4u || (size_t)4u + 2u * (size_t)p[3] + 3u > len) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->priority = p[0];
    out->timers = p[1];
    out->text_len = p[2];
    out->menus = p[3];
    out->menu = &p[4];
    at = 4u + 2u * (size_t)p[3];
    out->channels = p[at++];
    out->msl_len = p[at++];
    if ((size_t)out->msl_len > len - at - 1u) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->msl = &p[at];
    at += out->msl_len;
    if ((size_t)p[at] > len - at - 1u || p[at] % 3u != 0u) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->tar_count = (uint8_t)(p[at] / 3u);
    out->tars = &p[at + 1u];
    at += 1u + p[at];
    if (at < len) {
        out->services_given = true;
        out->services = p[at];
    }
    /* Clause 8.2.1.3.2.6: "'00': RFU". Clause 8.2.1.3.2.3: timers, channels, services; the item identifiers. */
    if (out->priority == 0x00u || out->timers > TIMERS_MAX || out->channels > CHANNELS_MAX || (out->services_given && out->services > SERVICES_MAX)) {
        return URDOS_INSTALL_PARAMS_REFUSED;
    }
    for (i = 0u; i < out->menus; i++) {
        uint8_t id = out->menu[2u * i + 1u];
        uint8_t j;

        if (id >= ITEM_FRAMEWORK_FIRST) {
            return URDOS_INSTALL_PARAMS_REFUSED;
        }
        for (j = 0u; id != 0u && j < i; j++) {
            if (out->menu[2u * j + 1u] == id) {
                return URDOS_INSTALL_PARAMS_REFUSED;
            }
        }
    }
    /* Clause 8.2.1.3.2.4.1: of the MSL Parameters only '01' Minimum SPI1 with one octet; the others are RFU or proprietary. */
    if (out->msl_len != 0u && (out->msl_len != 2u || out->msl[0] != 0x01u)) {
        return URDOS_INSTALL_PARAMS_REFUSED;
    }
    for (i = 0u; i < out->tar_count; i++) {
        uint8_t j;

        for (j = 0u; j < i; j++) {
            if (memcmp(&out->tars[3u * j], &out->tars[3u * i], 3u) == 0) {
                return URDOS_INSTALL_PARAMS_REFUSED;
            }
        }
    }
    return URDOS_INSTALL_PARAMS_OK;
}

urdos_install_params_status urdos_install_toolkit_of(const uint8_t *ea, size_t ea_len, urdos_install_toolkit *out)
{
    const uint8_t *v = NULL;
    uint8_t n = 0u;
    urdos_install_params_status s = urdos_install_system_member(ea, ea_len, EA_TOOLKIT, &v, &n);

    memset(out, 0, sizeof(*out));
    return (s == URDOS_INSTALL_PARAMS_OK) ? toolkit_read(v, n, out) : s;
}

urdos_install_params_status urdos_install_access_next(const uint8_t *field, size_t len, size_t *at, urdos_install_access *out)
{
    size_t i = *at;

    memset(out, 0, sizeof(*out));
    if (field == NULL || i >= len) {
        return URDOS_INSTALL_PARAMS_ABSENT;
    }
    /* Clause 8.2.1.3.2.2.2: the file system's AID (empty for the UICC's, else an ADF's of 5 to 16), the domain, the DAP. */
    out->aid_len = field[i++];
    if ((out->aid_len != 0u && (out->aid_len < AID_MIN || out->aid_len > AID_MAX)) || (size_t)out->aid_len + 1u > len - i) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->aid = &field[i];
    i += out->aid_len;
    out->domain_len = field[i++];
    if (out->domain_len == 0u || (size_t)out->domain_len + 1u > len - i) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->domain = &field[i];
    i += out->domain_len;
    out->dap_len = field[i++];
    if ((size_t)out->dap_len > len - i) {
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
    out->dap = &field[i];
    i += out->dap_len;
    *at = i;
    switch (urdos_access_domain_check_of(out->domain, out->domain_len)) {
    case URDOS_ACCESS_DOMAIN_TAKEN:
        return URDOS_INSTALL_PARAMS_OK;
    case URDOS_ACCESS_DOMAIN_NOT_TAKEN:
        /* Clause 8.2.1.3.2.5.1: "If the Access Domain Parameter (ADP) requested is not supported ... '6A80'". */
        return URDOS_INSTALL_PARAMS_REFUSED;
    default:
        return URDOS_INSTALL_PARAMS_MALFORMED;
    }
}

urdos_install_params_status urdos_install_access_of(const uint8_t *ea, size_t ea_len, bool admin, const uint8_t *aid, uint8_t aid_len,
                                                    urdos_install_access *out)
{
    const uint8_t *v = NULL;
    uint8_t n = 0u;
    size_t at = 0u;
    urdos_install_params_status s = urdos_install_system_member(ea, ea_len, admin ? EA_ADMIN_ACCESS : EA_ACCESS, &v, &n);

    memset(out, 0, sizeof(*out));
    if (s != URDOS_INSTALL_PARAMS_OK) {
        return s;
    }
    while ((s = urdos_install_access_next(v, n, &at, out)) == URDOS_INSTALL_PARAMS_OK) {
        if (out->aid_len == aid_len && (aid_len == 0u || memcmp(out->aid, aid, aid_len) == 0)) {
            return URDOS_INSTALL_PARAMS_OK;
        }
    }
    memset(out, 0, sizeof(*out));
    return s;
}

bool urdos_install_access_domain(void *ctx, uint16_t owner, uint16_t instance, const uint8_t *fs_aid, uint8_t fs_aid_len, urdos_access_domain *out)
{
    urdos_card *card = ctx;
    urdos_applet_record e;
    urdos_install_access a;
    uint8_t i;

    memset(out, 0, sizeof(*out));
    if (card == NULL || (fs_aid == NULL && fs_aid_len != 0u)) {
        return false;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(card, owner, i, &e) && e.instance == instance) {
            if (urdos_install_access_of(e.system, e.system_len, false, fs_aid, fs_aid_len, &a) != URDOS_INSTALL_PARAMS_OK ||
                a.domain_len > URDOS_ACCESS_DOMAIN_MAX) {
                return false;
            }
            out->len = a.domain_len;
            memcpy(out->value, a.domain, a.domain_len);
            return true;
        }
    }
    return false;
}

/* ---- what the card holds of the owner, by AID ---- */

typedef enum {
    OBJ_NONE = 0,
    OBJ_DOMAIN,
    OBJ_LOAD_FILE,
    OBJ_APPLET
} object_kind;

typedef struct {
    object_kind kind;
    uint8_t index;                  /* the domain's, or the load file's place */
    urdos_sd sd;
    urdos_load_file_record file;
    urdos_applet_record applet;
} object;

static bool same_aid(const uint8_t *a, uint8_t a_len, const uint8_t *b, uint8_t b_len)
{
    return a_len == b_len && memcmp(a, b, a_len) == 0;
}

/* The applet instance of the owner with this AID; false for none. */
static bool applet_by_aid(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, urdos_applet_record *out)
{
    uint8_t i;

    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(card, owner, i, out) && same_aid(out->aid, out->aid_len, aid, aid_len)) {
            return true;
        }
    }
    return false;
}

/* What of the domain's file system and its owner's registry has this AID (GPCS v2.4 clause 11.2.2.3.1: "full match"). */
static void sd_find_object(urdos_card *card, const urdos_fs *fs, bool owner_known, uint16_t owner, const uint8_t *aid, uint8_t aid_len, object *o)
{
    urdos_area *pkg = owner_known ? urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE) : NULL;
    uint8_t i;

    memset(o, 0, sizeof(*o));
    if (urdos_sd_by_aid(fs, aid, aid_len, &o->index) && urdos_sd_read(fs, o->index, &o->sd) && o->sd.aid_len == aid_len) {
        o->kind = OBJ_DOMAIN;
        return;
    }
    for (i = 0u; pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(pkg, i, &o->file) && same_aid(o->file.aid, o->file.aid_len, aid, aid_len)) {
            o->kind = OBJ_LOAD_FILE;
            o->index = i;
            return;
        }
    }
    if (owner_known && applet_by_aid(card, owner, aid, aid_len, &o->applet)) {
        o->kind = OBJ_APPLET;
    }
}

bool urdos_sd_aid_taken(urdos_card *card, uint16_t owner, bool platform, const uint8_t *aid, uint8_t aid_len)
{
    const urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_applet_record e;
    urdos_sd sd;
    object o;

    if (urdos_domain_aid_reserved(aid, aid_len)) {
        return true;
    }
    if (card->platform != NULL && urdos_sd_read(&card->platform->fs, URDOS_ISD_A_INDEX, &sd) && same_aid(sd.aid, sd.aid_len, aid, aid_len)) {
        return true;
    }
    /*
     * One name space for a domain a SEMS script made on the platform and the enabled profile's domains,
     * which SELECT and SEMS_SELECT look for in opposite orders (core/src/domain.c, core/src/sems_vio.c).
     */
    {
        const urdos_fs *other = urdos_domain_fs(card, !platform);
        uint8_t k = 0u;

        if (other != NULL && urdos_sd_by_aid(other, aid, aid_len, &k) && urdos_sd_read(other, k, &sd) && same_aid(sd.aid, sd.aid_len, aid, aid_len) &&
            (platform || urdos_sd_platform_ssd(card, k))) {
            return true;
        }
    }
    /* An ARA-C of the enabled profile or of the ISD-A, one name space with what SELECT reaches before it. */
    {
        urdos_ara_env env = urdos_ara_card_env(card);

        if (urdos_ara_aid_taken(&env, aid, aid_len)) {
            return true;
        }
    }
    if (fs != NULL) {
        sd_find_object(card, fs, true, owner, aid, aid_len, &o);
        if (o.kind != OBJ_NONE) {
            return true;
        }
    }
    return applet_by_aid(card, owner, aid, aid_len, &e);
}

/* ---- reading the data fields of Tables 11-43 to 11-47 ---- */

/* An LV of one octet of length: 0 (when `empty` allows it) or `min` to `max` octets. */
static bool lv(const uint8_t *d, size_t len, size_t *at, const uint8_t **value, uint8_t *n, uint8_t min, uint8_t max, bool empty)
{
    if (*at >= len) {
        return false;
    }
    *n = d[*at];
    if (!((*n == 0u && empty) || (*n >= min && *n <= max)) || len - *at - 1u < *n) {
        return false;
    }
    *value = &d[*at + 1u];
    *at += 1u + *n;
    return true;
}

/* A field of Tables 11-43 to 11-46 behind a length of one to three octets. */
static bool long_lv(const uint8_t *d, size_t len, size_t *at, const uint8_t **value, uint16_t *n)
{
    if (!urdos_sd_long_length(d, len, at, n) || len - *at < *n) {
        return false;
    }
    *value = &d[*at];
    *at += *n;
    return true;
}

/* An octet that has to be '00' (the "Length of data" rows). */
static bool zero(const uint8_t *d, size_t len, size_t *at)
{
    if (*at >= len || d[*at] != 0x00u) {
        return false;
    }
    *at += 1u;
    return true;
}

typedef struct {
    const uint8_t *sd_aid;     /* [for extradition], [for registry update] */
    uint8_t sd_aid_len;
    const uint8_t *elf;
    uint8_t elf_len;
    const uint8_t *module;
    uint8_t module_len;
    const uint8_t *aid;
    uint8_t aid_len;
    const uint8_t *priv;
    uint8_t priv_len;
    const uint8_t *params;
    uint16_t params_len;
    const uint8_t *token;
    uint16_t token_len;
    size_t token_at; /* Where the token's length field begins: the token is over what is before it */
} install_data;

/* The token's LV, its place kept (GPCS v2.4 section C.4: the token is over the data "excluding the Token and its length"). */
static bool token_lv(const uint8_t *d, size_t len, size_t *at, install_data *x)
{
    x->token_at = *at;
    return long_lv(d, len, at, &x->token, &x->token_len);
}

static bool privileges_lv(const uint8_t *d, size_t len, size_t *at, install_data *x, bool empty)
{
    /* Table 11-43: "'01', '03'" (Table 11-46 also '00'); CIC v2.1 clause 5.8.4.4: "coded on 2 bytes or more than 3 bytes, '6A80'". */
    return lv(d, len, at, &x->priv, &x->priv_len, 1u, 3u, empty) && x->priv_len != 2u;
}

static bool data_read(urdos_install_role role, const uint8_t *d, size_t len, install_data *x)
{
    size_t at = 0u;

    memset(x, 0, sizeof(*x));
    if (d == NULL) {
        return false;
    }
    switch (role) {
    case URDOS_INSTALL_FOR_INSTALL:
    case URDOS_INSTALL_FOR_INSTALL_AND_MAKE_SELECTABLE:
        /* Table 11-43 (page 191); the Install Parameters field "2-n", Mandatory. */
        if (!lv(d, len, &at, &x->elf, &x->elf_len, AID_MIN, AID_MAX, true) || !lv(d, len, &at, &x->module, &x->module_len, AID_MIN, AID_MAX, true) ||
            !lv(d, len, &at, &x->aid, &x->aid_len, AID_MIN, AID_MAX, false) || !privileges_lv(d, len, &at, x, false) ||
            !long_lv(d, len, &at, &x->params, &x->params_len) || x->params_len < 2u || !token_lv(d, len, &at, x)) {
            return false;
        }
        break;
    case URDOS_INSTALL_FOR_MAKE_SELECTABLE:
        /* Table 11-44 (page 192); CIC v2.1 clauses 5.8.6.1 and 5.8.6.2: the load file and module fields empty. */
        if (!zero(d, len, &at) || !zero(d, len, &at) || !lv(d, len, &at, &x->aid, &x->aid_len, AID_MIN, AID_MAX, false) ||
            !privileges_lv(d, len, &at, x, false) || !long_lv(d, len, &at, &x->params, &x->params_len) || !token_lv(d, len, &at, x)) {
            return false;
        }
        break;
    case URDOS_INSTALL_FOR_EXTRADITION:
        /* Table 11-45 (page 193). */
        if (!lv(d, len, &at, &x->sd_aid, &x->sd_aid_len, AID_MIN, AID_MAX, false) || !zero(d, len, &at) ||
            !lv(d, len, &at, &x->aid, &x->aid_len, AID_MIN, AID_MAX, false) || !zero(d, len, &at) || !long_lv(d, len, &at, &x->params, &x->params_len) ||
            !token_lv(d, len, &at, x)) {
            return false;
        }
        break;
    case URDOS_INSTALL_FOR_REGISTRY_UPDATE:
        /* Table 11-46 (page 194). */
        if (!lv(d, len, &at, &x->sd_aid, &x->sd_aid_len, AID_MIN, AID_MAX, true) || !zero(d, len, &at) ||
            !lv(d, len, &at, &x->aid, &x->aid_len, AID_MIN, AID_MAX, true) || !privileges_lv(d, len, &at, x, true) ||
            !long_lv(d, len, &at, &x->params, &x->params_len) || !token_lv(d, len, &at, x)) {
            return false;
        }
        break;
    case URDOS_INSTALL_FOR_PERSONALIZATION:
        /* Table 11-47 (page 195). */
        if (!zero(d, len, &at) || !zero(d, len, &at) || !lv(d, len, &at, &x->aid, &x->aid_len, AID_MIN, AID_MAX, false) || !zero(d, len, &at) ||
            !zero(d, len, &at) || !zero(d, len, &at)) {
            return false;
        }
        break;
    default:
        return false;
    }
    return at == len;
}

/* ---- the parameters fields of Tables 11-49 to 11-52 ---- */

typedef struct {
    bool c9_given;
    const uint8_t *c9;
    uint8_t c9_len;
    bool quota_given;
    uint32_t quota;
    bool volatile_quota_given;
    uint32_t volatile_quota;
    bool cgm_given;
    uint32_t cgm;
    bool cgm_volatile_given;
    uint32_t cgm_volatile;
    bool sim_toolkit;      /* 'CA' */
    bool global_service;   /* 'CB' */
    bool restrict_given;   /* 'D9' */
    uint8_t implicit_count;
    uint8_t implicit[URDOS_APPLET_IMPLICIT_MAX];
    const uint8_t *ea;
    uint16_t ea_len;
    bool ea_given;
    const uint8_t *provider;
    uint8_t provider_len;
} parameters;

/* Cumulative Granted Memory: "values up to 32767 may be coded as 2-byte or 4-byte integers; those above 32767 shall be coded as 4-byte". */
static bool cgm_value(const urdos_der_item *item, uint32_t *value)
{
    if (item->length == 2u) {
        *value = ((uint32_t)item->value[0] << 8) | item->value[1];
        return *value <= 0x7FFFu;
    }
    if (item->length == 4u) {
        *value = get32(item->value);
        return true;
    }
    return false;
}

/* 'CF' (Table 11-15): no RFU bit, a logical channel of 0 to 19; the contactless interface is one this card has not. */
static bool implicit_valid(uint8_t v)
{
    return (v & (CF_RFU | CF_CONTACTLESS)) == 0u && (v & CF_CHANNEL) <= CF_CHANNEL_MAX;
}

/* 'B6' (Tables 11-49 to 11-52): its four members of one octet or more; '5F20' kept when it fits the registry's room. */
static bool control_reference(const urdos_der_item *b6, parameters *p)
{
    size_t at = 0u;
    urdos_der_item m;
    urdos_der_in_status s;

    while ((s = urdos_der_in_next(b6->value, b6->length, &at, &m)) == URDOS_DER_IN_ITEM) {
        if ((m.tag == TAG_TV_ID_NUMBER || m.tag == TAG_TV_IMAGE_NUMBER || m.tag == TAG_PROVIDER_ID || m.tag == TAG_TOKEN_ID) && m.length < 1u) {
            return false;
        }
        if (m.tag == TAG_PROVIDER_ID) {
            if (m.length > URDOS_APPLET_PROVIDER_MAX) {
                return false;
            }
            p->provider = m.value;
            p->provider_len = (uint8_t)m.length;
        }
    }
    return s == URDOS_DER_IN_END;
}

/*
 * The parameters of `role` (Table 11-49 install, 11-50 make selectable, 11-51 extradition, 11-52 registry update), BER-TLV
 * (CIC v2.1 clauses 5.8.4.5, 5.8.6.5, 5.8.7.3): false for a field that does not read, a tag twice at its level, a value
 * of a length its row does not have, or a member 'EF' may not hold in that role (CIC v2.1 clause 5.8.6.5: "Other tags
 * (within tag 'EF') shall be rejected with a response of '6A80'"). Tags beside the table's: "The support of other tags ...
 * remains out of scope", read over.
 */
static bool parameters_read(urdos_install_role role, const uint8_t *d, size_t len, parameters *p)
{
    bool install = role == URDOS_INSTALL_FOR_INSTALL || role == URDOS_INSTALL_FOR_INSTALL_AND_MAKE_SELECTABLE;
    size_t at = 0u;
    urdos_der_item item;
    urdos_der_in_status s;
    bool seen_ef = false;
    bool seen_b6 = false;

    memset(p, 0, sizeof(*p));
    while ((s = urdos_der_in_next(d, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_APPLICATION_SPECIFIC && install) {
            if (p->c9_given || item.length > 0xFFu) {
                return false;
            }
            p->c9_given = true;
            p->c9 = item.value;
            p->c9_len = (uint8_t)item.length;
        } else if (item.tag == TAG_UICC_SYSTEM && install) {
            if (p->ea_given || item.length > URDOS_APPLET_SYSTEM_PARAMS_MAX) {
                return false;
            }
            p->ea_given = true;
            p->ea = item.value;
            p->ea_len = (uint16_t)item.length;
        } else if (item.tag == TAG_CONTROL_REFERENCE) {
            if (seen_b6 || !control_reference(&item, p)) {
                return false;
            }
            seen_b6 = true;
        } else if (item.tag == TAG_SYSTEM_SPECIFIC && role != URDOS_INSTALL_FOR_EXTRADITION) {
            size_t in = 0u;
            urdos_der_item m;
            urdos_der_in_status ms;
            uint32_t value = 0u;

            if (seen_ef) {
                return false;
            }
            seen_ef = true;
            while ((ms = urdos_der_in_next(item.value, item.length, &in, &m)) == URDOS_DER_IN_ITEM) {
                if (m.tag == TAG_IMPLICIT) {
                    if (m.length != 1u || !implicit_valid(m.value[0]) || p->implicit_count >= URDOS_APPLET_IMPLICIT_MAX) {
                        return false;
                    }
                    p->implicit[p->implicit_count++] = m.value[0];
                } else if (role == URDOS_INSTALL_FOR_MAKE_SELECTABLE) {
                    return false;
                } else if (m.tag == TAG_CL_PROTOCOL || m.tag == TAG_CL_USER || m.tag == TAG_CL_ETSI) {
                    /*
                     * TS 102 226 v19 clause 8.2.1.3.2.8 (page 31): "A UICC not supporting card emulation mode, reader mode or
                     * CLT activity observer shall return an error when the parameters related to the specific mode are
                     * present": the card has no contactless interface (exclusion X1). Card emulation's parameters are
                     * Amendment C's 'A0' and 'A1', reader mode's and the CLT observer's 'B0' (page 31: "shall be included in
                     * the System Specific Parameters (tag 'EF')"). '6A80' as every parameter refused here.
                     */
                    return false;
                } else if ((m.tag == TAG_CGM || m.tag == TAG_CGM_VOLATILE) && (install || role == URDOS_INSTALL_FOR_REGISTRY_UPDATE)) {
                    if (!cgm_value(&m, &value)) {
                        return false;
                    }
                    if (m.tag == TAG_CGM) {
                        p->cgm_given = true;
                        p->cgm = value;
                    } else {
                        p->cgm_volatile_given = true;
                        p->cgm_volatile = value;
                    }
                } else if (m.tag == TAG_GLOBAL_SERVICE) {
                    if (m.length < 2u || m.length % 2u != 0u) {
                        return false;
                    }
                    p->global_service = true;
                } else if (m.tag == TAG_RESTRICT && role == URDOS_INSTALL_FOR_REGISTRY_UPDATE) {
                    if (m.length != 1u) {
                        return false;
                    }
                    p->restrict_given = true;
                } else if ((m.tag == TAG_QUOTA || m.tag == TAG_VOLATILE_QUOTA || m.tag == TAG_RESERVED || m.tag == TAG_VOLATILE_RESERVED) && install) {
                    if (!urdos_sd_memory_value(&m, &value)) {
                        return false;
                    }
                    if (m.tag == TAG_QUOTA) {
                        p->quota_given = true;
                        p->quota = value;
                    } else if (m.tag == TAG_VOLATILE_QUOTA) {
                        p->volatile_quota_given = true;
                        p->volatile_quota = value;
                    }
                    /* 'D7' and 'D8' are DEPRECATED (Table 11-49): "their presence shall be anticipated but the content may be ignored". */
                } else if (m.tag == TAG_SIM_TOOLKIT && install) {
                    if (m.length < 1u) {
                        return false;
                    }
                    p->sim_toolkit = true;
                }
            }
            if (ms == URDOS_DER_IN_BAD) {
                return false;
            }
        }
    }
    return s == URDOS_DER_IN_END;
}

/* ---- what the domain performing the operation needs ---- */

/* The domain that received the command, read; an error to answer when it may not perform card content management. */
static urdos_sw performer(urdos_card *card, const urdos_sd_call *call, urdos_fs **fs, urdos_sd *me, bool management)
{
    *fs = urdos_domain_fs(card, call->platform);
    if (*fs == NULL || !urdos_sd_read(*fs, call->domain, me)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * GPCS v2.4 clauses 9.3.6 and 9.3.7: "check that its Life Cycle State is PERSONALIZED (only applicable to a Security
     * Domain other than the Issuer Security Domain)"; the MNO-SD is the profile's, the ISD-A read as a supplementary one.
     */
    if ((call->platform || call->domain != MNO_SD) && me->life_cycle != URDOS_SD_PERSONALIZED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!management) {
        return URDOS_SW_OK;
    }
    /* "Check that the requesting on-card entity is a Security Domain with Delegated Management or Authorized Management". */
    if (!urdos_privilege_held(me->privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT) &&
        !urdos_privilege_held(me->privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * "If the Security Domain ... has the Authorized Management privilege and the off-card entity ... is not
     * authenticated as its Security Domain Provider ... check that an Install Token is present": a session
     * on another domain's keys is not its provider. urdos_sd_install verified the token first and hands a
     * call whose keys are the domain's own; one that reaches here on another domain's keys had no token.
     */
    if (call->key_domain != call->domain) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

/* ---- what has to be unique on the card ---- */

/*
 * A TAR "already assigned on the card for a Toolkit Application instance" (TS 102 226 v19 clause 8.2.1.3.2.7,
 * page 31): the issuer domain's (TS 101 220 v19 Table D.1), a TAR Value of a domain, of an RFM instance, of
 * an applet instance's toolkit parameters; core/src/pkg_sd.c holds a profile's domains to the same.
 */
static bool tar_taken(urdos_card *card, const urdos_fs *fs, bool owner_known, uint16_t owner, const uint8_t tar[3])
{
    uint32_t value = ((uint32_t)tar[0] << 16) | ((uint32_t)tar[1] << 8) | tar[2];
    urdos_rfm rfm;
    urdos_sd sd;
    uint8_t index;
    uint8_t i;

#define ROW(code, name, format)   \
    if (value == (code)) {        \
        return true;              \
    }
    URDOS_DOMAIN_TAR_TABLE(ROW)
#undef ROW
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (urdos_sd_read(fs, i, &sd)) {
            uint8_t j;

            for (j = 0u; j < sd.tar_count; j++) {
                if (memcmp(sd.tars[j], tar, 3u) == 0) {
                    return true;
                }
            }
        }
    }
    if (urdos_rfm_by_tar(fs, tar, &index, &rfm)) {
        return true;
    }
    for (i = 0u; owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;
        urdos_install_toolkit tk;

        if (urdos_applet_rt_applet_at(card, owner, i, &e) && urdos_install_toolkit_of(e.system, e.system_len, &tk) == URDOS_INSTALL_PARAMS_OK) {
            uint8_t j;

            for (j = 0u; j < tk.tar_count; j++) {
                if (memcmp(&tk.tars[3u * j], tar, 3u) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

/* A menu item identifier "already allocated" (clause 8.2.1.3.2.3): one of another instance's toolkit parameters. */
static bool item_taken(urdos_card *card, uint16_t owner, uint8_t id)
{
    uint8_t i;

    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;
        urdos_install_toolkit tk;

        if (urdos_applet_rt_applet_at(card, owner, i, &e) && urdos_install_toolkit_of(e.system, e.system_len, &tk) == URDOS_INSTALL_PARAMS_OK) {
            uint8_t j;

            for (j = 0u; j < tk.menus; j++) {
                if (tk.menu[2u * j + 1u] == id) {
                    return true;
                }
            }
        }
    }
    return false;
}

/* Two implicit selections of one interface and channel (GPCS v2.4 clause 6.4.1). */
static bool implicit_clash(uint8_t a, uint8_t b)
{
    return (a & b & CF_CONTACT) != 0u && (a & CF_CHANNEL) == (b & CF_CHANNEL);
}

/*
 * Whether an implicit selection is registered for another Application than `except_domain` / `except_instance` on the
 * card I/O interface and channel of `value` ("if no other Application (other than the Issuer Security Domain) is already
 * registered as implicitly selectable", clause 6.4.1, page 67).
 */
static bool implicit_taken(urdos_card *card, const urdos_fs *fs, bool platform, bool owner_known, uint16_t owner, uint8_t value,
                           int except_domain, uint16_t except_instance)
{
    urdos_sd_install_params p;
    uint8_t i;
    uint8_t k;

    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if ((int)i == except_domain || (!platform && i == MNO_SD) || !urdos_sd_install_params_read(fs, i, false, &p)) {
            continue;
        }
        for (k = 0u; k < p.implicit_count; k++) {
            if (implicit_clash(p.implicit[k], value)) {
                return true;
            }
        }
    }
    for (i = 0u; owner_known && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;

        if (urdos_applet_rt_applet_at(card, owner, i, &e) && e.instance != except_instance) {
            for (k = 0u; k < e.implicit_count && k < URDOS_APPLET_IMPLICIT_MAX; k++) {
                if (implicit_clash(e.implicit[k], value)) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Whether an Application other than the Issuer Security Domain holds Card Reset (GPCS v2.4 clause 6.6.2: "Only one
 * Application or Security Domain in the card may be set with the Card Reset privilege at a time"; CIC v2.1 clause
 * 5.8.4.4: "If this bit is set and the Issuer Security Domain is not currently the Application having the Card Reset
 * Privilege ... '6985'"), and the same for any of URDOS_PRIV_UNIQUE_IN_PROFILE (SGP.02 v4.2 Annex C).
 */
static bool unique_taken(urdos_card *card, const urdos_fs *fs, bool platform, bool owner_known, uint16_t owner, uint32_t mask)
{
    urdos_sd sd;
    uint8_t i;

    for (i = 0u; mask != 0u && i < URDOS_SD_MAX; i++) {
        uint32_t held;

        if (!urdos_sd_read(fs, i, &sd)) {
            continue;
        }
        held = urdos_privileges_value(sd.privileges) & mask;
        /* The Issuer Security Domain's own Card Reset is the default it gives up (clause 6.6.2), not another's. */
        if (!platform && i == MNO_SD) {
            held &= ~(uint32_t)URDOS_PRIV_CARD_RESET;
        }
        if (held != 0u) {
            return true;
        }
    }
    for (i = 0u; owner_known && mask != 0u && i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;

        if (urdos_applet_rt_applet_at(card, owner, i, &e) && (urdos_privileges_value(e.privileges) & mask) != 0u) {
            return true;
        }
    }
    return false;
}

/* The Issuer Security Domain gives Card Reset up when another Application takes it ("This change shall be reflected in ISD privilege bytes"). */
static bool isd_gives_card_reset(urdos_fs *fs, bool platform)
{
    urdos_sd mno;

    if (platform || !urdos_sd_read(fs, MNO_SD, &mno) || !urdos_privilege_held(mno.privileges, (uint32_t)URDOS_PRIV_CARD_RESET)) {
        return true;
    }
    mno.privileges[0] = (uint8_t)(mno.privileges[0] & ~0x04u);
    return urdos_sd_write(fs, MNO_SD, &mno);
}

/* ---- the security domain's own parameters ('C9', CIC v2.1 Table 3-4) ---- */

/* A policy octet or two of '82' and '87' ("one or two bytes"), '83' one; no RFU bit of Table 3-5. */
static bool policy_value(const urdos_der_item *m, uint8_t out[2], bool two)
{
    if (m->length < 1u || m->length > (two ? 2u : 1u) || (m->value[0] & POLICY_RFU) != 0u || (m->length == 2u && (m->value[1] & POLICY_RFU) != 0u)) {
        return false;
    }
    out[0] = m->value[0];
    /* "If the value is composed of a single byte, then the policy applies to both Applications and Executable Load Files." */
    out[1] = (m->length == 2u) ? m->value[1] : m->value[0];
    return true;
}

/*
 * The Secure Channel Protocols the card has for a domain (CIC v2.1 clause 3.1.1; core/src/domain.c, core/src/rfm.c):
 * SCP03 '03' with an "i" of a random card challenge (b5 clear; R-MAC and R-ENC b6 and b7 offered), SCP80 '80' of TS 102
 * 225 (whose "i" the clause does not define, '00').
 */
static bool scp_taken(uint8_t scp, uint8_t i)
{
    /*
     * SCP03D-01: Amendment D v1.1.2 Table 5-1 (page 16): b5 the random or pseudo-random challenge (both taken
     * since INITIALIZE UPDATE serves each), b7 b6 '00', '01' or '11' (R-ENCRYPTION never without R-MAC), b4 to b1
     * RFU '0', b8 reserved. A42: Amendment D v1.2 Table 5-1 (page 15) b1 S16 mode, taken (urdos_scp03_i_valid).
     */
    /*
     * CIC-02: and SCP81 '81' (GP Amendment B v1.2 clause 3.2.2, core/src/scp81.c) with an "i" of the TLS versions the
     * card has (URDOS_SCP81_I_SUPPORTED), as TCA test specification v3.4 PE-SecurityDomain-MNO-SD-5's '81 02 81 04'.
     */
    /*
     * And SCP82 '82' (GP Amendment M v1.0 clause 3.2.1, Table 3-2) with an "i" of the DTLS versions
     * the card has, as TCA test specification v3.4 PE-SecurityDomain-MNO-SD-12's '81 02 82 04'.
     */
    return (scp == 0x03u && urdos_scp03_i_valid(i)) || (scp == 0x80u && i == 0x00u) ||
           (scp == 0x81u && i != 0u && (i & (uint8_t)~URDOS_SCP81_I_SUPPORTED) == 0u) || (scp == URDOS_SCP82_IDENTIFIER && urdos_scp82_options_taken(i));
}

/* CIC v2.1 Table 3-4 (page 28): "If Application Specific Parameters are invalid or not correctly formatted, then ... '6A80'". */
static bool sd_parameters(const uint8_t *c9, uint8_t len, urdos_sd_install_params *p)
{
    size_t at = 0u;
    urdos_der_item m;
    urdos_der_in_status s;
    unsigned seen = 0u;

    while ((s = urdos_der_in_next(c9, len, &at, &m)) == URDOS_DER_IN_ITEM) {
        unsigned bit = 0u;

        if (m.tag == TAG_SD_SCP) {
            /* '81', "0 to N" occurrences of two octets. */
            if (m.length != 2u || p->scp_count >= URDOS_SD_INSTALL_SCP_MAX || !scp_taken(m.value[0], m.value[1])) {
                return false;
            }
            p->scp[p->scp_count][0] = m.value[0];
            p->scp[p->scp_count][1] = m.value[1];
            p->scp_count++;
            continue;
        }
        if (m.tag == TAG_SD_ACCEPT_EXTRADITION) {
            bit = 1u;
            if (!policy_value(&m, p->accept_extradition, true)) {
                return false;
            }
        } else if (m.tag == TAG_SD_ACCEPT_DELETION) {
            uint8_t two[2];

            bit = 2u;
            if (!policy_value(&m, two, false)) {
                return false;
            }
            p->accept_deletion = two[0];
        } else if (m.tag == TAG_SD_EXPLICIT_PERSONALIZATION) {
            bit = 4u;
            if (m.length != 0u) {
                return false;
            }
            p->explicit_personalization = true;
        } else if (m.tag == TAG_SD_ACCEPT_RELEASE) {
            bit = 8u;
            if (!policy_value(&m, p->accept_release, true)) {
                return false;
            }
        } else if (m.tag == TAG_SD_CASD_CAPABILITY) {
            /* '86' is the CASD's (Amendment A), a domain this card does not make: the ECASD is the eUICC's own. */
            return false;
        } else if (URDOS_DER_FORM(m.tag) == URDOS_DER_CONTEXT || URDOS_DER_FORM(m.tag) == URDOS_DER_CONTEXT_CONSTRUCTED) {
            /* "All other tags are reserved by GlobalPlatform for usage in configuration documents" (GPCS v2.4 page 197). */
            continue;
        } else {
            continue;
        }
        if ((seen & bit) != 0u) {
            return false;
        }
        seen |= bit;
    }
    return s == URDOS_DER_IN_END;
}

/* ---- the Toolkit parameters DAP and the Access Domain DAP ---- */

/*
 * TS 102 226 v19 clauses 8.2.1.3.2.2.3 and 8.2.1.3.2.5.3 (pages 27 and 30): AES CMAC under key '02' of version '11'
 * of the Issuer Security Domain (for an Access Domain DAP the domain of the file system's application: on a profile
 * the MNO-SD for the UICC file system and every ADF), over the instance AID and the parameters each with its length;
 * the MAC as long as the key's. Rows A55 and A57: a triple DES key there takes TS 102 226 v12.0.0's text of the same
 * clauses (pages 26 and 29), "If padding is required by the algorithm, the data is appended by '80' and filled up
 * with zero or more '00'. If DES is used, MAC in CBC mode with initial chaining value set to zero shall be used":
 * the whole last block, 8 octets. URDOS_SW_OK, '6985' for no such key, '6982' for a DAP that does not verify.
 */
static urdos_sw dap_verified(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, const uint8_t *fs_aid, uint8_t fs_aid_len, bool with_fs,
                             const uint8_t *data, uint8_t data_len, const uint8_t *dap, uint8_t dap_len)
{
    urdos_sd_keyset set;
    uint8_t msg[1u + AID_MAX + 1u + AID_MAX + 1u + 255u];
    uint8_t mac[16];
    size_t n = 0u;
    urdos_sw sw = URDOS_SW_OK;

    /* The MNO-SD computes it itself, the holder's use of the key's access ('02' keeps it from the MNO-SD). */
    if (!urdos_sd_keyset_read(fs, MNO_SD, URDOS_SD_DAP_VERSION, &set) ||
        (set.keys[DAP_KEY_INDEX].type != URDOS_SD_AES_TYPE && set.keys[DAP_KEY_INDEX].type != URDOS_SD_DES_TYPE) ||
        !urdos_sd_key_access_allows(set.keys[DAP_KEY_INDEX].attr.access, true, false)) {
        urdos_wipe(&set, sizeof(set));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    msg[n++] = aid_len;
    memcpy(&msg[n], aid, aid_len);
    n += aid_len;
    if (with_fs) {
        msg[n++] = fs_aid_len;
        memcpy(&msg[n], fs_aid, fs_aid_len);
        n += fs_aid_len;
    }
    msg[n++] = data_len;
    memcpy(&msg[n], data, data_len);
    n += data_len;
    if (set.keys[DAP_KEY_INDEX].type == URDOS_SD_DES_TYPE) {
        if (dap_len != URDOS_TDEA_BLOCK || !urdos_tdea_mac(set.keys[DAP_KEY_INDEX].data, set.keys[DAP_KEY_INDEX].len, URDOS_TDEA_PAD_80, msg, n, mac) ||
            !urdos_same_octets(mac, dap, URDOS_TDEA_BLOCK)) {
            sw = URDOS_SW_SECURITY_NOT_SATISFIED;
        }
    } else {
        uint8_t mac_len = set.keys[DAP_KEY_INDEX].mac_len;

        if (mac_len == 0u || mac_len > sizeof(mac)) {
            mac_len = 8u;
        }
        /* A424: the DAP key masked (urdos/mask.h). */
        if (dap_len != mac_len || !urdos_mask_aes_cmac(set.keys[DAP_KEY_INDEX].data, set.keys[DAP_KEY_INDEX].len, msg, n, mac, mac_len) ||
            !urdos_same_octets(mac, dap, mac_len)) {
            sw = URDOS_SW_SECURITY_NOT_SATISFIED;
        }
    }
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(mac, sizeof(mac));
    return sw;
}

/*
 * The 'EA' value of an applet's INSTALL: its members '80', 'C3', '81', '82' each once and well formed; the toolkit
 * parameters held to TS 102 226 v19 clauses 8.2.1.3.2.3 to 8.2.1.3.2.7 and to the card (identifiers, TARs); each access
 * domain to clause 8.2.1.3.2.5.1; each DAP verified. '6A80' for anything the clauses refuse.
 */
static urdos_sw system_checked(urdos_card *card, const urdos_fs *fs, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *ea,
                               uint16_t ea_len)
{
    static const uint8_t MEMBERS[4] = { EA_TOOLKIT, EA_TOOLKIT_DAP, EA_ACCESS, EA_ADMIN_ACCESS };
    size_t at = 0u;
    unsigned seen = 0u;
    const uint8_t *v = NULL;
    uint8_t n = 0u;
    urdos_install_toolkit tk;
    uint8_t m;

    /* Every member once: a tag, one octet of length, its value. */
    while (at < ea_len) {
        uint8_t k;

        if (ea_len - at < 2u || (size_t)ea[at + 1u] > ea_len - at - 2u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        for (k = 0u; k < 4u; k++) {
            if (ea[at] == MEMBERS[k]) {
                if ((seen & (1u << k)) != 0u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                seen |= 1u << k;
            }
        }
        at += 2u + ea[at + 1u];
    }
    if ((seen & 1u) != 0u) {
        uint8_t i;

        if (urdos_install_toolkit_of(ea, ea_len, &tk) != URDOS_INSTALL_PARAMS_OK) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* "If the requested item identifier is already allocated ... the card shall reject the INSTALL command". */
        for (i = 0u; i < tk.menus; i++) {
            if (tk.menu[2u * i + 1u] != 0u && item_taken(card, owner, tk.menu[2u * i + 1u])) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        for (i = 0u; i < tk.tar_count; i++) {
            if (tar_taken(card, fs, true, owner, &tk.tars[3u * i])) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    if ((seen & 2u) != 0u) {
        const uint8_t *dap = NULL;
        uint8_t dap_len = 0u;
        urdos_sw sw;

        /* A DAP of the toolkit parameters needs them. */
        if ((seen & 1u) == 0u || urdos_install_system_member(ea, ea_len, EA_TOOLKIT, &v, &n) != URDOS_INSTALL_PARAMS_OK ||
            urdos_install_system_member(ea, ea_len, EA_TOOLKIT_DAP, &dap, &dap_len) != URDOS_INSTALL_PARAMS_OK) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = dap_verified(fs, aid, aid_len, NULL, 0u, false, v, n, dap, dap_len);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    for (m = 0u; m < 2u; m++) {
        urdos_install_access e;
        urdos_install_params_status s;
        bool uicc = false;

        at = 0u;
        if ((seen & (4u << m)) == 0u) {
            continue;
        }
        (void)urdos_install_system_member(ea, ea_len, (m == 0u) ? EA_ACCESS : EA_ADMIN_ACCESS, &v, &n);
        while ((s = urdos_install_access_next(v, n, &at, &e)) == URDOS_INSTALL_PARAMS_OK) {
            if (e.aid_len == 0u) {
                if (uicc) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                uicc = true;
            }
            if (e.dap_len != 0u) {
                urdos_sw sw = dap_verified(fs, aid, aid_len, e.aid, e.aid_len, true, e.domain, e.domain_len, e.dap, e.dap_len);

                if (sw != URDOS_SW_OK) {
                    return sw;
                }
            }
        }
        if (s != URDOS_INSTALL_PARAMS_ABSENT) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return URDOS_SW_OK;
}

/* ---- INSTALL [for install] (and make selectable) ---- */

static const uint8_t SD_LOAD_FILE[URDOS_SD_LOAD_FILE_AID_LEN] = URDOS_SD_LOAD_FILE_AID;
static const uint8_t SD_MODULE[URDOS_SD_MODULE_AID_LEN] = URDOS_SD_MODULE_AID;

/* The first index of the file system no domain has; false when every one is taken. */
static bool free_index(const urdos_fs *fs, uint8_t *index)
{
    urdos_sd sd;
    uint8_t i;

    for (i = 1u; i < URDOS_SD_MAX; i++) {
        if (!urdos_sd_read(fs, i, &sd) && urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD, urdos_fs_mf(fs), i) == URDOS_OBJECT_NONE) {
            *index = i;
            return true;
        }
    }
    return false;
}

bool urdos_sd_platform_ssd(const urdos_card *card, uint8_t index)
{
    urdos_sd sd;

    /*
     * On the platform's file system the card itself puts the ISD-A (its index), the CASD (GP
     * Amendment A v1.2 clause 3.1) and the records of the ISD-R and the ECASD (urdos/sd_isdr.h,
     * urdos/ecasd.h); every other domain there is a Supplementary Security Domain a SEMS script made.
     */
    if (card == NULL || card->platform == NULL || index == URDOS_ISD_A_INDEX || index >= URDOS_SD_MAX ||
        !urdos_sd_read(&card->platform->fs, index, &sd)) {
        return false;
    }
    return !urdos_casd_is(card, true, index) && !urdos_sd_isdr_is(&card->platform->fs, index) && !urdos_ecasd_is(&card->platform->fs, index);
}

uint8_t urdos_sd_platform_ssds(const urdos_card *card)
{
    uint8_t n = 0u;
    uint8_t i;

    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (urdos_sd_platform_ssd(card, i)) {
            n++;
        }
    }
    return n;
}

/* The CGM of the nearest ancestor of `index` that has one, and what its sub-hierarchy has granted below it already. */
static bool ancestor_cgm(const urdos_fs *fs, uint8_t index, uint32_t *cgm, uint32_t *granted)
{
    urdos_sd_install_params p;
    urdos_sd sd;
    uint8_t at = index;
    unsigned n;
    uint8_t i;

    *granted = 0u;
    for (n = 0u; n <= URDOS_SD_MAX; n++) {
        if (urdos_sd_install_params_read(fs, at, false, &p) && p.cgm_given) {
            *cgm = p.cgm;
            for (i = 0u; i < URDOS_SD_MAX; i++) {
                urdos_sd_install_params q;

                if (i != at && urdos_sd_is_ancestor(fs, at, i) && urdos_sd_install_params_read(fs, i, false, &q) && q.cgm_given) {
                    *granted += q.cgm;
                }
            }
            return true;
        }
        if (!urdos_sd_read(fs, at, &sd) || sd.associated == at) {
            return false;
        }
        at = sd.associated;
    }
    return false;
}

/*
 * GPCS v2.4 clause 9.8 (page 148): "The CGM amount shall not exceed the memory space currently available on the card"
 * (the owner's package and heap areas' room), and "If an ancestor Security Domain is already assigned a CGM amount, then
 * the newly assigned CGM amount shall be lower than, and is charged against" it. `under` the domain it is set for, or
 * the one the new domain is associated with.
 */
static bool cgm_fits(urdos_card *card, const urdos_fs *fs, bool owner_known, uint16_t owner, uint8_t under, uint32_t amount, uint32_t was)
{
    uint32_t cgm = 0u;
    uint32_t granted = 0u;
    uint32_t room = owner_known ? urdos_sd_load_room_left(card, owner, URDOS_AREA_PACKAGE, PACKAGE_ROOM) +
                                      urdos_sd_load_room_left(card, owner, URDOS_AREA_HEAP, HEAP_ROOM)
                                : 0u;

    if (amount > room + was) {
        return false;
    }
    if (ancestor_cgm(fs, under, &cgm, &granted)) {
        granted = (granted >= was) ? granted - was : 0u;
        return granted <= cgm && amount < cgm - granted;
    }
    return true;
}

static urdos_sw install_domain(urdos_card *card, const urdos_sd_call *call, urdos_fs *fs, const urdos_sd *me, bool owner_known, uint16_t owner,
                               const install_data *x, const parameters *p, bool selectable)
{
    urdos_sd_install_params kept;
    urdos_install_toolkit tk;
    urdos_sd sd;
    uint8_t index = 0u;
    uint32_t verdict;
    urdos_fs_error e;

    /* CIC v2.1 clause 5.8.4.2: the module of the domain load file is 'A0 00 00 01 51 53 50 41'; another '6A88'. */
    if (x->module_len != 0u && !same_aid(x->module, x->module_len, SD_MODULE, sizeof(SD_MODULE))) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* CIC v2.1 clause 5.8.4.3: "If this AID is already used to identify an Application or Executable Load File ... '6985'". */
    if (urdos_sd_aid_taken(card, owner, call->platform, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(&sd, 0, sizeof(sd));
    memset(&kept, 0, sizeof(kept));
    sd.aid_len = x->aid_len;
    memcpy(sd.aid, x->aid, x->aid_len);
    if (x->priv_len == 1u) {
        urdos_privileges_extend(URDOS_PRIV_KIND_SSD, x->priv[0], sd.privileges);
    } else {
        memcpy(sd.privileges, x->priv, 3u);
    }
    /* An Application cannot come from the domain load file: what it makes is a domain (CIC v2.1 clause 3.3.1.1). */
    if (!urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* CIC v2.1 clause 5.8.4.4: "If this field specifies a privilege that is not allowed, a response of '6A80'". */
    if (urdos_privileges_check(URDOS_PRIV_KIND_SSD, sd.privileges, NULL) != URDOS_PRIV_OK ||
        urdos_privileges_grantable(me->privileges, !call->platform && call->domain == MNO_SD, sd.privileges) != URDOS_PRIV_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    verdict = urdos_privileges_value(sd.privileges);
    /* CIC v2.1 clause 5.8.5.1: Card Reset in [for install] alone '6A80'; with make selectable, '6985' when another has it. */
    if ((verdict & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && !selectable) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (unique_taken(card, fs, call->platform, owner_known, owner, verdict & URDOS_PRIV_UNIQUE_IN_PROFILE)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * The platform's file system takes a Supplementary Security Domain under the ISD-A from a SEMS
     * script alone, the INSTALL [for install] the SEMS Application generates on the virtual I/O (GP
     * Amendment I v1.2 clause 7.9.3: "shall generate an INSTALL [for install] ... APDU command");
     * an INSTALL of a domain on any other transport makes none there ('6985', register page UD-23).
     */
    if (call->platform && call->transport != URDOS_SD_BY_SEMS) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * A platform domain is selected by its AID alone and reached by no secured packet (core/src/domain.c, core/src/ota.c):
     * no Card Reset, no Implicit Selection ('CF') and no toolkit parameters ('EA') for it, "a privilege that is not allowed"
     * and wrong data, '6A80' (CIC v2.1 clause 5.8.4.4; UD-23). Nor Delegated Management: a domain of the platform that
     * loads, installs or deletes works in the ISD-A's package area, which is the ISD-A's alone (UD-23).
     */
    if (call->platform && ((verdict & ((uint32_t)URDOS_PRIV_CARD_RESET | (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) != 0u ||
                           p->implicit_count != 0u || p->ea_given)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* GPCS v2.4 page 197: "Tags 'C7' (DEPRECATED) and 'C8' are not supported for installation of SDs"; 'EA' is the applets'. */
    if (p->quota_given || p->volatile_quota_given || p->sim_toolkit) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* An install without 'C9' has the defaults of Table 3-4 (D2: TS 103 481 v16.6's install parameters have none). */
    if (p->c9_given && !sd_parameters(p->c9, p->c9_len, &kept)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* The domain's TAR Value(s) and MSL from its toolkit parameters (TCA v3.4.1 clause 8.6.5), as a profile's. */
    if (p->ea_given) {
        const uint8_t *v = NULL;
        uint8_t n = 0u;
        uint8_t i;

        if (urdos_install_system_member(p->ea, p->ea_len, EA_TOOLKIT, &v, &n) == URDOS_INSTALL_PARAMS_OK) {
            if (toolkit_read(v, n, &tk) != URDOS_INSTALL_PARAMS_OK || tk.tar_count > URDOS_SD_TARS) {
                return URDOS_SW_INCORRECT_DATA;
            }
            for (i = 0u; i < tk.tar_count; i++) {
                if (tar_taken(card, fs, owner_known, owner, &tk.tars[3u * i])) {
                    return URDOS_SW_INCORRECT_DATA;
                }
            }
            sd.tar_count = tk.tar_count;
            memcpy(sd.tars, tk.tars, 3u * (size_t)tk.tar_count);
            sd.msl_len = tk.msl_len;
            memcpy(sd.msl, tk.msl, tk.msl_len);
        }
    }
    /* 'CF' with make selectable only (page 197: "Tag 'CF' may be present ... for the combined INSTALL [for install and make selectable]"). */
    if (p->implicit_count != 0u && !selectable) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (index = 0u; index < p->implicit_count; index++) {
        if ((p->implicit[index] & CF_CONTACT) != 0u && implicit_taken(card, fs, false, owner_known, owner, p->implicit[index], -1, 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        kept.implicit[kept.implicit_count++] = p->implicit[index];
    }
    /* GPCS v2.4 clause 6.4.1: Card Reset and make selectable without 'CF': the Basic Logical Channel of the contact interface. */
    if ((verdict & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && p->implicit_count == 0u) {
        kept.implicit[kept.implicit_count++] = CF_CONTACT;
    }
    if (p->cgm_given && !cgm_fits(card, fs, owner_known, owner, call->domain, p->cgm, 0u)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    kept.cgm_given = p->cgm_given;
    kept.cgm = p->cgm;
    kept.cgm_volatile_given = p->cgm_volatile_given;
    kept.cgm_volatile = p->cgm_volatile;
    kept.provider_len = p->provider_len;
    if (p->provider_len != 0u) {
        memcpy(kept.provider, p->provider, p->provider_len);
    }
    kept.kept = true;
    /*
     * The platform's room for what scripts make is measured (budget.json "platform", tests/test_sems_k47.c test_k52_room):
     * URDOS_SD_PLATFORM_SSD_MAX domains, then "Not enough memory space" (GPCS v2.4 Table 11-55, '6A84').
     */
    if (call->platform && urdos_sd_platform_ssds(card) >= URDOS_SD_PLATFORM_SSD_MAX) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (!free_index(fs, &index)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /* CIC v2.1 clause 3.3.1.2: "A newly created Supplementary Security Domain (SSD) is associated with the Security Domain that requested the installation". */
    sd.associated = call->domain;
    sd.life_cycle = selectable ? LCS_SELECTABLE : LCS_INSTALLED;
    /*
     * The domain's record, the object of its OTA counters made with it (core/src/sd.c) and its install
     * parameters, all three or none: '6A84' "Not enough memory space" (GPCS v2.4 clause 11.5.3.2, Table
     * 11-55) before anything is written, so that no lack of room for the parameters leaves '6581' and a
     * doomed transaction. Before Card Reset is given up too, which a refusal after it would leave given up.
     */
    if (!urdos_sd_objects_room(fs, 3u, URDOS_SD_SIZE + URDOS_OTA_COUNTER_OCTETS + RECORD_SIZE)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if ((verdict & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && !isd_gives_card_reset(fs, false)) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    e = urdos_sd_create(fs, index, &sd);
    if (e == URDOS_FS_OK) {
        e = params_write(fs, index, &kept);
        if (e != URDOS_FS_OK) {
            /* The record is there and its parameters are not: the transaction goes. */
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        return URDOS_SW_OK;
    }
    if (e == URDOS_FS_ERR_FULL) {
        /* A Card Reset given up above goes with the command, as install_applet's refusals do. */
        if ((verdict & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    urdos_tx_doom(urdos_card_tx(card));
    return URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* The Executable Load File of the owner's registry with this AID and its Executable Module of `module`. */
static urdos_sw module_of(urdos_card *card, uint16_t owner, const install_data *x, urdos_load_file_record *file)
{
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    uint8_t i;
    uint8_t m;

    for (i = 0u; pkg != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(pkg, i, file) && same_aid(file->aid, file->aid_len, x->elf, x->elf_len)) {
            /* CIC v2.1 clause 5.8.4.2: "If this value does not identify an Executable Module ... '6A88'". */
            for (m = 0u; m < file->modules; m++) {
                uint8_t aid[URDOS_APPLET_AID_MAX];
                uint8_t aid_len = 0u;

                if (urdos_applet_rt_load_file_module(pkg, file, m, aid, &aid_len) && same_aid(aid, aid_len, x->module, x->module_len)) {
                    return URDOS_SW_OK;
                }
            }
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
    }
    /* CIC v2.1 clause 5.8.4.1: "If this value does not identify an Executable Load File ... '6A88'". */
    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

static urdos_sw install_applet(urdos_card *card, const urdos_sd_call *call, urdos_fs *fs, const urdos_sd *me, bool owner_known, uint16_t owner,
                               const install_data *x, const parameters *p, bool selectable)
{
    urdos_load_file_record file;
    urdos_applet_install_request r;
    uint8_t privileges[3];
    uint8_t elf_sd = 0u;
    uint32_t value;
    urdos_sw sw;
    uint8_t i;

    if (!owner_known || x->module_len == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * A build without an applet runtime (meson option applet_runtime false) has no load file in its registry, so
     * module_of answers '6A88' as for any load file that is not there (CIC v2.1 clauses 5.8.4.1 and 5.8.4.2, page 54).
     */
    sw = module_of(card, owner, x, &file);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* CIC v2.1 clause 5.8.4.3 (page 54); "this AID may however be the same as the AID of an Executable Module". */
    if (urdos_sd_aid_taken(card, owner, call->platform, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (x->priv_len == 1u) {
        urdos_privileges_extend(URDOS_PRIV_KIND_APPLICATION, x->priv[0], privileges);
    } else {
        memcpy(privileges, x->priv, 3u);
    }
    /*
     * GP Amendment H v1.1 clause 3.4 (page 20), during an ELF Upgrade Session: an instance of the old or new ELF
     * versions, one with the AID of an instance the Restore Phase is to create, or with its Card Reset or Final Application.
     */
    if (urdos_elf_involved_load_file(card, owner, x->elf, x->elf_len) || urdos_elf_expected_instance(card, owner, x->aid, x->aid_len) ||
        urdos_elf_involved_privileges(card, owner, privileges)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* CIC v2.1 clause 5.8.4.4: B1.b8 set "and the Executable Load File AID does not identify the Executable Load File of installable Supplementary Security Domains" '6985'. */
    if (urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (urdos_privileges_check(URDOS_PRIV_KIND_APPLICATION, privileges, NULL) != URDOS_PRIV_OK ||
        urdos_privileges_grantable(me->privileges, !call->platform && call->domain == MNO_SD, privileges) != URDOS_PRIV_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    value = urdos_privileges_value(privileges);
    if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && (!selectable || call->platform)) {
        /* CIC v2.1 clause 5.8.5.1; and no applet of the ISD-A takes the card's basic channel from the enabled profile. */
        return URDOS_SW_INCORRECT_DATA;
    }
    if (unique_taken(card, fs, call->platform, true, owner, value & URDOS_PRIV_UNIQUE_IN_PROFILE)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Install Parameters "shall contain at least Application Specific Install Parameters (tag 'C9')" (CIC v2.1 clause
     * 5.8.4.5), where TS 103 481 v16.6's cases (6.5.3.2.3 to 6.5.3.2.31, pages 82 to 98) send 'EF' and 'EA' alone and
     * expect '90 00': without 'C9' the applet gets no application data.
     */
    /* The runtime's install parameters: the instance AID, the privileges as control info and the 'C9' value, each with its length, in 127 octets. */
    if (3u + (unsigned)x->aid_len + 3u + (unsigned)p->c9_len > BARRAY_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* TS 102 226 v19 clause 8.2.1.3.2.2: 'CA' and 'EA' together '6A80'. */
    if (p->sim_toolkit && p->ea_given) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (p->ea_given) {
        sw = system_checked(card, fs, owner, x->aid, x->aid_len, p->ea, p->ea_len);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    if (p->implicit_count != 0u && !selectable) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (i = 0u; i < p->implicit_count; i++) {
        if ((p->implicit[i] & CF_CONTACT) != 0u && implicit_taken(card, fs, call->platform, true, owner, p->implicit[i], -1, 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* CIC v2.1 clause 5.8.4.5: 'C8' "Check that the specified amount of memory space ... is currently available. If not, '6A84'". */
    if (p->quota_given && p->quota > urdos_sd_load_room_left(card, owner, URDOS_AREA_HEAP, HEAP_ROOM)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /*
     * GPCS v2.4 clause 9.3.6 (page 112): "If the Security Domain performing the installation is not the Security Domain
     * associated with the Executable Load File ..., check that the Security Domain associated with the Executable Load
     * File accepts this installation"; CIC v2.1 clause 3.3.3 (page 31): "An SD shall always accept a request for
     * installation ... made by an ancestor SD with the AM privilege".
     */
    if (!urdos_sd_by_aid(fs, file.sd_aid, file.sd_aid_len, &elf_sd) ||
        (elf_sd != call->domain && !urdos_sd_is_ancestor(fs, call->domain, elf_sd))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(&r, 0, sizeof(r));
    r.owner = owner;
    r.load_file_aid = x->elf;
    r.load_file_aid_len = x->elf_len;
    r.module_aid = x->module;
    r.module_aid_len = x->module_len;
    r.instance_aid = x->aid;
    r.instance_aid_len = x->aid_len;
    r.privileges = privileges;
    r.applet_params = p->c9;
    r.applet_params_len = p->c9_len;
    r.sd_aid = file.sd_aid;
    r.sd_aid_len = file.sd_aid_len;
    r.selectable = selectable;
    r.implicit = p->implicit;
    r.implicit_count = p->implicit_count;
    r.quota = p->quota_given ? p->quota : 0u;
    r.volatile_quota = p->volatile_quota_given ? p->volatile_quota : 0u;
    r.system_params = p->ea_given ? p->ea : NULL;
    r.system_params_len = p->ea_given ? p->ea_len : 0u;
    r.provider = p->provider;
    r.provider_len = p->provider_len;
    if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && !isd_gives_card_reset(fs, call->platform)) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    switch (urdos_applet_rt_install(card, &r)) {
    case URDOS_APPLET_INSTALL_OK:
        return URDOS_SW_OK;
    /*
     * "If the OPEN determines that card resources are insufficient for installing the
     * Application ..., the OPEN shall terminate the installation process, return the
     * appropriate error" (GPCS v2.4 clause 9.3.6, page 113), these two as the refusals below:
     * a Card Reset given up above goes with the command, and the MNO-SD holds it again.
     */
    case URDOS_APPLET_INSTALL_UNKNOWN_MODULE:
        if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_APPLET_INSTALL_FULL:
        if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    case URDOS_APPLET_INSTALL_FAULT:
        /* The guard counted it and aborted the command's transaction: "Memory failure". */
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    case URDOS_APPLET_INSTALL_STORAGE:
        /* A write of the instance's Toolkit Registry entry refused, the transaction doomed: "Memory failure". */
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    case URDOS_APPLET_INSTALL_UNSUPPORTED:
        /*
         * The stub of a build without an applet runtime; not reached, since module_of finds no load file there first. If
         * it were: no Executable Load File of the AID, '6A88' (CIC v2.1 clause 5.8.4.1, page 54).
         */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_APPLET_INSTALL_BAD_PARAMETERS:
        /* TS 102 226 v19 clauses 8.2.1.3.2.3 and 8.2.1.3.2.7: the toolkit runtime refused the toolkit parameters, '6A80'. */
        if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_INCORRECT_DATA;
    case URDOS_APPLET_INSTALL_NOT_BUILT:
        /*
         * GPCS v2.4 Table 11-10's "No specific diagnosis": every check of the card held and the runtime makes
         * no instance yet (urdos/applet_rt.h). A word of its own, so that a test tells it from a refusal.
         */
        if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    case URDOS_APPLET_INSTALL_AID_IN_USE:
    case URDOS_APPLET_INSTALL_REFUSED:
    default:
        /*
         * "If the OPEN determines that ... the Runtime Environment does not currently allow the installation, the OPEN
         * shall terminate the installation process, return the appropriate error" (page 113): the conditions of use
         * are not met. A Card Reset given up above goes with the command: the caller aborts what a refusal wrote.
         */
        if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
}

/*
 * A315, TCA eUICC Profile Package v3.4.1 clause 8.7.3, "The coding of the following parameters for the
 * ApplicationInstance shall follow the coding defined for Install for Install": the checks of install_applet
 * above that hold for an instance of a PE-Application, on the profile's file system being installed (`fs`) and
 * its owner, whose areas are attached in the third space (core/src/pkg_app.c): the instance AID unique in the
 * profile and among the reserved ones, no Security Domain privilege, the privileges coded as Tables 11-7 to
 * 11-9 have them, Card Reset only for an instance made selectable (and the MNO-SD giving it up), the
 * privileges unique in a profile, the 'EA' members (TAR values and item identifiers unique in the profile,
 * DAPs), the implicit selections and the 'C8' quota. There is no performing domain and no grantor's privilege:
 * "The ApplicationInstance is used to instantiate and personalise applications" by the profile's own package.
 */
urdos_sw urdos_sd_install_instance_checks(urdos_card *card, urdos_fs *fs, uint16_t owner, const uint8_t *aid, uint8_t aid_len,
                                          const uint8_t privileges[3], bool selectable, const uint8_t *ea, uint16_t ea_len, const uint8_t *implicit,
                                          uint8_t implicit_count, bool quota_given, uint32_t quota)
{
    uint32_t value = urdos_privileges_value(privileges);
    urdos_sd sd;
    object o;
    uint8_t i;
    urdos_sw sw;

    if (urdos_domain_aid_reserved(aid, aid_len) ||
        (card->platform != NULL && urdos_sd_read(&card->platform->fs, URDOS_ISD_A_INDEX, &sd) && same_aid(sd.aid, sd.aid_len, aid, aid_len))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* An ARA of the profile being installed or of the ISD-A has the AID (core/src/ara_install.c). */
    {
        uint8_t ara = 0u;

        if (urdos_ara_find(fs, aid, aid_len, &ara) || (card->platform != NULL && urdos_ara_find(&card->platform->fs, aid, aid_len, &ara))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    sd_find_object(card, fs, true, owner, aid, aid_len, &o);
    if (o.kind != OBJ_NONE) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (urdos_privileges_check(URDOS_PRIV_KIND_APPLICATION, privileges, NULL) != URDOS_PRIV_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && !selectable) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (unique_taken(card, fs, false, true, owner, value & URDOS_PRIV_UNIQUE_IN_PROFILE)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (ea != NULL && ea_len != 0u) {
        sw = system_checked(card, fs, owner, aid, aid_len, ea, ea_len);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    if (implicit_count != 0u && !selectable) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (i = 0u; i < implicit_count; i++) {
        if (!implicit_valid(implicit[i])) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if ((implicit[i] & CF_CONTACT) != 0u && implicit_taken(card, fs, false, true, owner, implicit[i], -1, 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (quota_given && quota > urdos_sd_load_room_left(card, owner, URDOS_AREA_HEAP, HEAP_ROOM)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if ((value & (uint32_t)URDOS_PRIV_CARD_RESET) != 0u && !isd_gives_card_reset(fs, false)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/*
 * INSTALL [for install] of the resident ARA's load file, through a domain of the enabled profile or through
 * the ISD-A: an instance on the performing domain's file system, associated with it, its rules by INSTALL
 * [for personalization] after it. The module's AID makes the profile's ARA-M instance; another an ARA-C.
 */
static urdos_sw install_ara(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint16_t owner, const install_data *x,
                            const parameters *p, bool selectable)
{
    urdos_ara_env env = urdos_ara_card_env(card);
    urdos_ara_instance_spec spec;
    uint8_t index = 0u;

    memset(&spec, 0, sizeof(spec));
    spec.module = x->module;
    spec.module_len = x->module_len;
    if (!urdos_ara_is_module(x->module, x->module_len)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * CIC v2.1 clause 5.8.4.3: an AID in use '69 85'. The module's AID is reserved for everything but the profile's own ARA-M
     * instance (core/src/domain.c); whether the profile has one already is urdos_ara_create's to say.
     */
    if (urdos_ara_is_module(x->aid, x->aid_len) ? call->platform : urdos_sd_aid_taken(card, owner, call->platform, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (x->priv_len == 1u) {
        urdos_privileges_extend(URDOS_PRIV_KIND_APPLICATION, x->priv[0], spec.privileges);
    } else {
        memcpy(spec.privileges, x->priv, 3u);
    }
    if (!urdos_privilege_held(spec.privileges, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN) &&
        urdos_privileges_grantable(me->privileges, !call->platform && call->domain == MNO_SD, spec.privileges) != URDOS_PRIV_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * The ARA has no place for toolkit or access parameters ('EA', 'CA'), implicit selection ('CF') or a provider: '6A 80'
     * as CIC v2.1 clause 5.8.4.5 answers parameters a card does not take. 'C9' and the quotas are read over.
     */
    if (p->ea_given || p->sim_toolkit || p->implicit_count != 0u || p->provider_len != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    spec.platform = call->platform;
    spec.aid = x->aid;
    spec.aid_len = x->aid_len;
    spec.sd = call->domain;
    spec.life_cycle = selectable ? URDOS_ARA_SELECTABLE : URDOS_ARA_INSTALLED;
    return urdos_ara_instance_make(&env, &spec, &index);
}

static urdos_sw for_install(urdos_card *card, const urdos_sd_call *call, const install_data *x, const parameters *p, bool selectable)
{
    urdos_fs *fs = NULL;
    urdos_sd me;
    uint16_t owner = 0u;
    bool owner_known;
    urdos_sw sw = performer(card, call, &fs, &me, true);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    /* Table 11-49: 'CB' is Global Service's, 'D9' is no install parameter; CIC v2.1 clause 5.8.4.5: 'CB' not supported '6A80'. */
    if (p->global_service) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (x->elf_len == URDOS_SD_LOAD_FILE_AID_LEN && memcmp(x->elf, SD_LOAD_FILE, URDOS_SD_LOAD_FILE_AID_LEN) == 0) {
        return install_domain(card, call, fs, &me, owner_known, owner, x, p, selectable);
    }
    if (urdos_ara_is_load_file(x->elf, x->elf_len)) {
        return install_ara(card, call, &me, owner, x, p, selectable);
    }
    /* An empty load file AID belongs to the combined process alone (Table 11-43), which is not built. */
    if (x->elf_len == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return install_applet(card, call, fs, &me, owner_known, owner, x, p, selectable);
}

/* ---- INSTALL [for make selectable] ---- */

static urdos_sw make_selectable(urdos_card *card, const urdos_sd_call *call, const install_data *x, const parameters *p)
{
    urdos_fs *fs = NULL;
    urdos_sd me;
    uint16_t owner = 0u;
    bool owner_known;
    object o;
    uint8_t i;
    bool card_reset;
    urdos_sd_install_params kept;
    urdos_sw sw = performer(card, call, &fs, &me, true);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    sd_find_object(card, fs, owner_known, owner, x->aid, x->aid_len, &o);
    /*
     * An instance of the resident ARA of the domain's file system, made SELECTABLE under the checks below as
     * they apply to it; it takes no Card Reset and no implicit selection ('6A 80', as INSTALL [for install]).
     */
    if (o.kind != OBJ_DOMAIN && o.kind != OBJ_APPLET) {
        urdos_ara_env env = urdos_ara_card_env(card);
        urdos_fs *own = call->platform ? env.platform : env.fs;
        urdos_ara a;
        uint8_t place = 0u;

        if (own == NULL || !urdos_ara_find(own, x->aid, x->aid_len, &place) || !urdos_ara_read(own, place, &a)) {
            /* CIC v2.1 clause 5.8.6.3: "If this value does not identify an Application ... '6A88'"; a load file is none. */
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (a.life_cycle != URDOS_ARA_INSTALLED || (a.sd != call->domain && !urdos_sd_is_ancestor(fs, call->domain, a.sd))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if ((x->priv_len != 0u && (x->priv[0] & 0x04u) != 0u) || p->implicit_count != 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        return urdos_ara_set_life_cycle(&env, (uint8_t)(call->platform ? (URDOS_ARA_ON_PLATFORM | place) : place), URDOS_ARA_SELECTABLE);
    }
    /* "If the specified Application is not in the INSTALLED Life Cycle State, a response of '6985'". */
    if ((o.kind == OBJ_DOMAIN ? o.sd.life_cycle : o.applet.life_cycle) != LCS_INSTALLED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * GPCS v2.4 clause 9.3.7 (page 114): "If the Security Domain making the Application selectable is not the associated
     * Security Domain of the Application, check that the Security Domain associated with the Application accepts";
     * CIC v2.1 clause 3.3.3: always from an ancestor with AM.
     */
    {
        uint8_t assoc = 0u;

        if (o.kind == OBJ_DOMAIN) {
            assoc = o.sd.associated;
        } else if (!urdos_sd_by_aid(fs, o.applet.sd_aid, o.applet.sd_aid_len, &assoc)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (assoc != call->domain && !urdos_sd_is_ancestor(fs, call->domain, assoc)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* CIC v2.1 clause 5.8.6.4: "only bit B1.b3 (Card Reset) shall be taken into account and other privilege bits shall be ignored". */
    card_reset = (x->priv[0] & 0x04u) != 0u;
    if (card_reset && (call->platform || unique_taken(card, fs, call->platform, owner_known, owner, (uint32_t)URDOS_PRIV_CARD_RESET))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (i = 0u; i < p->implicit_count; i++) {
        if ((p->implicit[i] & CF_CONTACT) != 0u &&
            implicit_taken(card, fs, call->platform, owner_known, owner, p->implicit[i], (o.kind == OBJ_DOMAIN) ? (int)o.index : -1,
                           (o.kind == OBJ_APPLET) ? o.applet.instance : 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /*
     * What can refuse the command without writing is asked before Card Reset is given
     * up, which a refusal after it would leave given up: the domain's install parameters
     * read, and the implicit selections the domain or the applet would then have.
     */
    memset(&kept, 0, sizeof(kept));
    if (o.kind == OBJ_DOMAIN) {
        if (!urdos_sd_install_params_read(fs, o.index, false, &kept)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        if (kept.implicit_count + p->implicit_count + (card_reset && p->implicit_count == 0u ? 1u : 0u) > URDOS_SD_INSTALL_IMPLICIT_MAX) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    } else if (o.applet.implicit_count + p->implicit_count + (card_reset && p->implicit_count == 0u ? 1u : 0u) > URDOS_APPLET_IMPLICIT_MAX) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (card_reset && !isd_gives_card_reset(fs, call->platform)) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (o.kind == OBJ_DOMAIN) {
        bool params_changed = p->implicit_count != 0u || card_reset;

        for (i = 0u; i < p->implicit_count; i++) {
            kept.implicit[kept.implicit_count++] = p->implicit[i];
        }
        if (card_reset && p->implicit_count == 0u) {
            kept.implicit[kept.implicit_count++] = CF_CONTACT;
        }
        o.sd.life_cycle = LCS_SELECTABLE;
        if (card_reset) {
            o.sd.privileges[0] = (uint8_t)(o.sd.privileges[0] | 0x04u);
        }
        kept.kept = true;
        if (!urdos_sd_write(fs, o.index, &o.sd) || (params_changed && params_write(fs, o.index, &kept) != URDOS_FS_OK)) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        return URDOS_SW_OK;
    }
    for (i = 0u; i < p->implicit_count; i++) {
        o.applet.implicit[o.applet.implicit_count++] = p->implicit[i];
    }
    if (card_reset && p->implicit_count == 0u) {
        o.applet.implicit[o.applet.implicit_count++] = CF_CONTACT;
    }
    if (card_reset) {
        o.applet.privileges[0] = (uint8_t)(o.applet.privileges[0] | 0x04u);
    }
    o.applet.life_cycle = LCS_SELECTABLE;
    if (!urdos_applet_rt_applet_write(card, &o.applet)) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/* ---- INSTALL [for extradition], and the extradition [for registry update] asks for ---- */

/*
 * Whether `index` and every domain below it would hold the rule of CIC v2.1 clause 3.3.3 with `new_parent` above:
 * "If a personalized SD has the Authorized Management privilege (AM), then none of its ancestor SDs ... has the AM
 * privilege", and no domain becomes its own descendant.
 */
static bool hierarchy_holds(const urdos_fs *fs, uint8_t index, uint8_t new_parent)
{
    urdos_sd sd;
    uint8_t i;
    bool above_am = false;
    uint8_t at = new_parent;
    unsigned n;

    if (new_parent == index) {
        return true;
    }
    if (urdos_sd_is_ancestor(fs, index, new_parent)) {
        return false;
    }
    for (n = 0u; n < URDOS_SD_MAX && urdos_sd_read(fs, at, &sd); n++) {
        above_am = above_am || urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT);
        if (sd.associated == at) {
            break;
        }
        at = sd.associated;
    }
    if (!above_am) {
        return true;
    }
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if ((i == index || urdos_sd_is_ancestor(fs, index, i)) && urdos_sd_read(fs, i, &sd) && sd.life_cycle == URDOS_SD_PERSONALIZED &&
            urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT)) {
            return false;
        }
    }
    return true;
}

/* The policies of a domain (the defaults for one installed otherwise). */
static urdos_sd_install_params policies_of(const urdos_fs *fs, bool platform, uint8_t index)
{
    urdos_sd_install_params p;

    if (!urdos_sd_install_params_read(fs, index, !platform && index == MNO_SD, &p)) {
        /* A record that does not read accepts nothing: the default policy of Table 3-5. */
        memset(&p, 0, sizeof(p));
    }
    return p;
}

static urdos_sw extradite(urdos_card *card, const urdos_sd_call *call, urdos_fs *fs, bool owner_known, uint16_t owner, const uint8_t *sd_aid,
                          uint8_t sd_aid_len, const uint8_t *aid, uint8_t aid_len, bool apply)
{
    urdos_sd target;
    uint8_t target_index = 0u;
    uint8_t from = 0u;
    object o;
    bool elf;

    /* CIC v2.1 clause 5.8.7.1: "If this value does not identify a Security Domain present within the GlobalPlatform Registry, '6A88'". */
    if (!urdos_sd_by_aid(fs, sd_aid, sd_aid_len, &target_index) || !urdos_sd_read(fs, target_index, &target) || target.aid_len != sd_aid_len) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    sd_find_object(card, fs, owner_known, owner, aid, aid_len, &o);
    /* Clause 5.8.7.2: "If this value does not identify any Application or Executable Load File ... '6A88'". */
    if (o.kind == OBJ_NONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    elf = o.kind == OBJ_LOAD_FILE;
    if (o.kind == OBJ_DOMAIN) {
        from = o.sd.associated;
    } else if (!urdos_sd_by_aid(fs, elf ? o.file.sd_aid : o.applet.sd_aid, elf ? o.file.sd_aid_len : o.applet.sd_aid_len, &from)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 5.8.7.1: "If the specified Security Domain is a Supplementary Security Domain that is not in the
     * PERSONALIZED Life Cycle State, a response of '6985'", and its policy ('82') accepts this extradition; the domain's
     * own extradition to itself makes it a root (CIC v2.1 clause 3.3.3) and is no other domain's to accept.
     */
    if (!(o.kind == OBJ_DOMAIN && o.index == target_index)) {
        urdos_sd_install_params tp = policies_of(fs, call->platform, target_index);

        if ((call->platform || target_index != MNO_SD) && target.life_cycle != URDOS_SD_PERSONALIZED) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!urdos_sd_accepts(fs, call->platform, target_index, call->domain, tp.accept_extradition[elf ? 1 : 0])) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* Clause 5.8.7.2: the domain it is associated with accepts this "explicit Extradition operation" by its '87'. */
    {
        urdos_sd_install_params fp = policies_of(fs, call->platform, from);

        if (from != call->domain && !urdos_sd_accepts(fs, call->platform, from, call->domain, fp.accept_release[elf ? 1 : 0])) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (o.kind == OBJ_DOMAIN) {
        /* The MNO-SD is the profile's root; CIC v2.1 clause 3.3.3: "The ISD is the only Security Domain able to ... Extradite a Security Domain with Authorized Management privilege". */
        if ((!call->platform && o.index == MNO_SD) || (urdos_privilege_held(o.sd.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT) &&
                                                         (call->platform || call->domain != MNO_SD))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!hierarchy_holds(fs, o.index, target_index)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (!apply) {
        return URDOS_SW_OK;
    }
    if (o.kind == OBJ_DOMAIN) {
        o.sd.associated = target_index;
        if (!urdos_sd_write(fs, o.index, &o.sd)) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    } else if (elf) {
        urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);

        if (pkg == NULL || urdos_applet_rt_load_file_associate(pkg, o.index, target.aid, target.aid_len) != URDOS_LOAD_FILE_OK) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    } else {
        o.applet.sd_aid_len = target.aid_len;
        memcpy(o.applet.sd_aid, target.aid, target.aid_len);
        if (!urdos_applet_rt_applet_write(card, &o.applet)) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    return URDOS_SW_OK;
}

static urdos_sw for_extradition(urdos_card *card, const urdos_sd_call *call, const install_data *x)
{
    urdos_fs *fs = NULL;
    urdos_sd me;
    uint16_t owner = 0u;
    bool owner_known;
    urdos_sw sw = performer(card, call, &fs, &me, true);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    /* Amd H v1.1 page 20, "INSTALL [for extradition] ... identifying one of the Application instances expected to be created". */
    if (owner_known && urdos_elf_expected_instance(card, owner, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return extradite(card, call, fs, owner_known, owner, x->sd_aid, x->sd_aid_len, x->aid, x->aid_len, true);
}

/* ---- INSTALL [for registry update] ---- */

static urdos_sw for_registry_update(urdos_card *card, const urdos_sd_call *call, const install_data *x, const parameters *p)
{
    urdos_fs *fs = NULL;
    urdos_sd me;
    uint16_t owner = 0u;
    bool owner_known;
    object o;
    uint8_t i;
    urdos_sw sw = performer(card, call, &fs, &me, true);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    /* Amd H v1.1 page 20, "INSTALL ... [for registry update] ... identifying one of the Application instances expected to be created". */
    if (owner_known && urdos_elf_expected_instance(card, owner, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Page 199: "If the Restrict Parameter is present and the card does not implement the option the card shall reject
     * the command"; CIC v2.1 clause 5.8.9: privileges "If the update of privileges is not supported and the
     * Privileges field is present ... '6A80'"; 'CB' is Global Service's.
     */
    if (p->restrict_given || x->priv_len != 0u || p->global_service) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* No Application AID: the OPEN's own parameters, "The Security Domain processing the command shall be the ISD. Otherwise ... '6985'"; it has none to update but 'D9'. */
    if (x->aid_len == 0u) {
        if (call->platform || call->domain != MNO_SD) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        return (x->sd_aid_len == 0u && p->implicit_count == 0u && !p->cgm_given && !p->cgm_volatile_given) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
    }
    sd_find_object(card, fs, owner_known, owner, x->aid, x->aid_len, &o);
    if (o.kind == OBJ_NONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * CIC v2.1 clause 5.8.9: "the Security Domain processing the command shall be an ancestor SD with the AM privilege
     * ... An exception to this rule is that the ISD is also able to update the system parameters of any Security Domain
     * that is extradited to itself", and "A Supplementary Security Domain ... cannot update its own system parameters".
     */
    {
        uint8_t assoc = 0u;
        bool ancestor;

        if (o.kind == OBJ_DOMAIN && o.index == call->domain) {
            /* "Only the ISD is able to update its own system parameters." */
            ancestor = !call->platform && call->domain == MNO_SD;
        } else if (o.kind == OBJ_DOMAIN) {
            ancestor = urdos_sd_is_ancestor(fs, call->domain, o.index) || (!call->platform && call->domain == MNO_SD && o.sd.associated == o.index);
        } else {
            if (!urdos_sd_by_aid(fs, (o.kind == OBJ_LOAD_FILE) ? o.file.sd_aid : o.applet.sd_aid,
                                 (o.kind == OBJ_LOAD_FILE) ? o.file.sd_aid_len : o.applet.sd_aid_len, &assoc)) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            ancestor = assoc == call->domain || urdos_sd_is_ancestor(fs, call->domain, assoc);
        }
        if (!ancestor) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* What it may update: an Application's or a domain's implicit selection and a domain's CGM; a load file has none of them. */
    if (o.kind == OBJ_LOAD_FILE && (p->implicit_count != 0u || p->cgm_given || p->cgm_volatile_given)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (o.kind == OBJ_APPLET && (p->cgm_given || p->cgm_volatile_given)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (i = 0u; i < p->implicit_count; i++) {
        if ((p->implicit[i] & CF_CONTACT) != 0u &&
            implicit_taken(card, fs, call->platform, owner_known, owner, p->implicit[i], (o.kind == OBJ_DOMAIN) ? (int)o.index : -1,
                           (o.kind == OBJ_APPLET) ? o.applet.instance : 0u)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* Every check before any write: the extradition's first ("shall either all succeed or no update shall occur"). */
    if (x->sd_aid_len != 0u) {
        sw = extradite(card, call, fs, owner_known, owner, x->sd_aid, x->sd_aid_len, x->aid, x->aid_len, false);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    if (o.kind == OBJ_DOMAIN) {
        urdos_sd_install_params kept;

        if (!urdos_sd_install_params_read(fs, o.index, !call->platform && o.index == MNO_SD, &kept)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        /*
         * GPCS v2.4 clause 9.8 (page 149): "Once assigned to a Security Domain, a CGM amount can be increased or decreased";
         * "Support for assigning a CGM amount (using the INSTALL [for registry update] command) to a Security Domain that was
         * initially installed without a CGM amount is implementation dependent": not here.
         */
        if (p->cgm_given && (!kept.cgm_given || !cgm_fits(card, fs, owner_known, owner, kept.cgm_given ? o.sd.associated : o.index, p->cgm, kept.cgm))) {
            return kept.cgm_given ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (p->cgm_volatile_given && !kept.cgm_volatile_given) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if ((unsigned)kept.implicit_count + p->implicit_count > URDOS_SD_INSTALL_IMPLICIT_MAX) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
        if (x->sd_aid_len != 0u && extradite(card, call, fs, owner_known, owner, x->sd_aid, x->sd_aid_len, x->aid, x->aid_len, true) != URDOS_SW_OK) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        if (p->implicit_count != 0u || p->cgm_given || p->cgm_volatile_given) {
            for (i = 0u; i < p->implicit_count; i++) {
                kept.implicit[kept.implicit_count++] = p->implicit[i];
            }
            if (p->cgm_given) {
                kept.cgm = p->cgm;
            }
            if (p->cgm_volatile_given) {
                kept.cgm_volatile = p->cgm_volatile;
            }
            kept.kept = true;
            if (params_write(fs, o.index, &kept) != URDOS_FS_OK) {
                urdos_tx_doom(urdos_card_tx(card));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
        return URDOS_SW_OK;
    }
    if (o.kind == OBJ_APPLET && (unsigned)o.applet.implicit_count + p->implicit_count > URDOS_APPLET_IMPLICIT_MAX) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (x->sd_aid_len != 0u && extradite(card, call, fs, owner_known, owner, x->sd_aid, x->sd_aid_len, x->aid, x->aid_len, true) != URDOS_SW_OK) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (o.kind == OBJ_APPLET && p->implicit_count != 0u) {
        /* The extradition above may have written the entry: read it again before the implicit selection is added. */
        if (!applet_by_aid(card, owner, x->aid, x->aid_len, &o.applet)) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        for (i = 0u; i < p->implicit_count; i++) {
            o.applet.implicit[o.applet.implicit_count++] = p->implicit[i];
        }
        if (!urdos_applet_rt_applet_write(card, &o.applet)) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    return URDOS_SW_OK;
}

/* ---- INSTALL [for personalization] ---- */

/* The reserved AID of the profile's ISD-P (SGP.22 v2.7 clause 5.4.1), whose personalisation is ES6's (core/src/sd_metadata.c). */
static bool reserved_isd_p(const install_data *x)
{
    static const uint8_t HEAD[12] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u };

    return x->aid_len == AID_MAX && memcmp(x->aid, HEAD, sizeof(HEAD)) == 0;
}

bool urdos_sd_personalization_target(const urdos_card *card, uint8_t transport, uint8_t channel, uint8_t domain, bool platform, uint8_t *target)
{
    const urdos_sd_load_context *l = &card->load;

    if (!l->perso.active || l->perso.transport != transport || l->perso.domain != domain || l->perso.platform != platform ||
        (transport == (uint8_t)URDOS_SD_BY_SCP03 && l->perso.channel != channel)) {
        return false;
    }
    *target = l->perso.target;
    return true;
}

void urdos_sd_personalization_end(urdos_card *card)
{
    memset(&card->load.perso, 0, sizeof(card->load.perso));
}

static urdos_sw for_personalization(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp,
                                    const install_data *x)
{
    urdos_fs *fs = NULL;
    urdos_sd me;
    uint16_t owner = 0u;
    bool owner_known;
    object o;
    uint8_t assoc = 0u;
    urdos_sw sw;

    /* The ISD-P of the enabled profile under its reserved AID: ES6 UpdateMetadata (SGP.22 v2.7 clause 5.4.1). */
    if (reserved_isd_p(x)) {
        return call->platform ? URDOS_SW_INCORRECT_P1P2 : urdos_sd_install_personalisation(card, call, cmd, resp);
    }
    sw = performer(card, call, &fs, &me, false);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* CIC v2.1 clause 5.8.8: "If the Security Domain processing this command does not have the Trusted Path privilege, '6985'". */
    if (!urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_TRUSTED_PATH)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * An access rule application of the profile, managed by STORE DATA "through its security domain, using the
     * standard GlobalPlatform INSTALL [for personalization] command" (GPD_SPE_013 v1.1.0.10 clause 5.1, page 50).
     */
    if (urdos_ara_perso_target(card, x->aid, x->aid_len, call->domain, call->platform, &assoc, &sw)) {
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (call->response_room < 1u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        memset(&card->load.perso, 0, sizeof(card->load.perso));
        card->load.perso.active = true;
        card->load.perso.transport = (uint8_t)call->transport;
        card->load.perso.channel = card->channel;
        card->load.perso.domain = call->domain;
        card->load.perso.platform = call->platform;
        card->load.perso.target = assoc;
        card->load.perso.ara = true;
        urdos_ara_perso_begin(card, assoc);
        resp->buf[0] = 0x00u;
        resp->len = 1u;
        return URDOS_SW_OK;
    }
    /*
     * The ISD-A is personalised at manufacture only, and so are its applets: INSTALL [for
     * personalization] through it reaches its own ARA-Cs alone (their rules have no other way in).
     */
    if (call->platform) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    /* Amd H v1.1 page 20, "INSTALL ... [for personalization] ... identifying one of the Application instances expected to be created". */
    if (owner_known && urdos_elf_expected_instance(card, owner, x->aid, x->aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sd_find_object(card, fs, owner_known, owner, x->aid, x->aid_len, &o);
    if (o.kind != OBJ_DOMAIN && o.kind != OBJ_APPLET) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (o.kind == OBJ_DOMAIN) {
        assoc = o.sd.associated;
    } else if (!urdos_sd_by_aid(fs, o.applet.sd_aid, o.applet.sd_aid_len, &assoc)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 5.8.8.1: "If the specified Application is not associated with the Security Domain processing this
     * command, '6985'"; "If the specified Application does neither implement the Application nor the
     * Personalization interface, '6985'" (an applet's class, urdos_applet_rt_applet_at's `personalizable`); "If
     * the specified Application is a Supplementary Security Domain in the PERSONALIZED Life Cycle State, '6985'".
     */
    if (assoc != call->domain || (o.kind == OBJ_DOMAIN && o.index == call->domain)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (o.kind == OBJ_APPLET ? !o.applet.personalizable : o.sd.life_cycle == URDOS_SD_PERSONALIZED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (call->response_room < 1u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    card->load.perso.active = true;
    card->load.perso.transport = (uint8_t)call->transport;
    card->load.perso.channel = card->channel;
    card->load.perso.domain = call->domain;
    card->load.perso.platform = call->platform;
    card->load.perso.target = o.index;
    /* A252: an applet's STORE DATA commands go to its processData (GPCS v2.4 Annex A.1.11; core/src/sd_metadata.c). */
    card->load.perso.applet = o.kind == OBJ_APPLET;
    card->load.perso.owner = owner;
    card->load.perso.instance = o.kind == OBJ_APPLET ? o.applet.instance : 0u;
    resp->buf[0] = 0x00u;
    resp->len = 1u;
    return URDOS_SW_OK;
}

/* ---- Delegated Management's tokens and receipts for the INSTALL roles ---- */

/* The elements of a receipt (Tables C-12 to C-14) the operation would change, read before it. */
#define RECEIPT_DATA_MAX (3u * (1u + AID_MAX) + 1u + 3u + 3u + 255u)
typedef struct {
    bool delegated;       /* the domain performing the operation has Delegated Management: a receipt follows */
    bool any;             /* a domain up the hierarchy generates receipts */
    uint8_t generator;
    const uint8_t *token_id;
    size_t token_id_len;
    uint8_t old_sd_len;   /* the domain the object was associated with before an extradition */
    uint8_t old_sd[AID_MAX];
    uint8_t elf_len;      /* the load file of the instance made selectable */
    uint8_t elf[AID_MAX];
} delegation;

/*
 * GPCS v2.4 clauses 9.1.3.2, 9.1.3.3 and 9.3.6 to 9.3.9: a token where the domain has Delegated Management, or Authorized
 * Management with an off-card entity that is not its provider; CIC v2.1 clauses 5.8.4.6 and 5.8.7.4: a token at a domain
 * without Delegated Management '6A80' (with Authorized Management and another provider the token is taken as
 * clause 9.1.3.2 asks), verified by the closest Token Verification domain up the hierarchy, '6982' when it fails. Once
 * verified, the call goes on as the provider's (*call points at `authorised`). With Delegated Management, what the
 * receipt needs is looked at here (section C.1.1.2).
 */
static urdos_sw delegated_begins(urdos_card *card, const urdos_sd_call **call, urdos_sd_call *authorised, const urdos_command *cmd,
                                 const install_data *x, delegation *d)
{
    urdos_fs *fs = urdos_domain_fs(card, (*call)->platform);
    urdos_sd me;
    bool needs;
    urdos_sw sw;

    memset(d, 0, sizeof(*d));
    if (fs == NULL || !urdos_sd_read(fs, (*call)->domain, &me)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    needs = urdos_token_needed(&me, (*call)->key_domain == (*call)->domain);
    if (!needs) {
        return (x->token_len != 0u) ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
    }
    (void)urdos_token_id_of(x->params, x->params_len, &d->token_id, &d->token_id_len);
    sw = urdos_token_verify(fs, (*call)->domain, cmd->p1, cmd->p2, cmd->data, x->token_at, x->token, x->token_len, d->token_id, d->token_id_len, 0u);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    *authorised = **call;
    authorised->key_domain = authorised->domain;
    *call = authorised;
    if (urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        sw = urdos_receipt_ready(fs, (*call)->domain, &d->any, &d->generator);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        d->delegated = true;
    }
    return URDOS_SW_OK;
}

/* What an extradition's or a make selectable's receipt needs of the object as it is before the operation. */
static void receipt_data_before(urdos_card *card, const urdos_sd_call *call, urdos_install_role role, const install_data *x, delegation *d)
{
    urdos_fs *fs = urdos_domain_fs(card, call->platform);
    uint16_t owner = 0u;
    bool owner_known = urdos_sd_load_owner(card, call->platform, &owner);
    object o;
    urdos_sd sd;

    if (fs == NULL || x->aid_len == 0u) {
        return;
    }
    sd_find_object(card, fs, owner_known, owner, x->aid, x->aid_len, &o);
    if (role == URDOS_INSTALL_FOR_MAKE_SELECTABLE) {
        /* Table C-12: the Executable Load File AID; a domain's is the domains' load file (UICC Configuration v2.0 clause 3.1.3). */
        if (o.kind == OBJ_APPLET) {
            d->elf_len = o.applet.load_file_aid_len;
            memcpy(d->elf, o.applet.load_file_aid, d->elf_len);
        } else if (o.kind == OBJ_DOMAIN) {
            d->elf_len = URDOS_SD_LOAD_FILE_AID_LEN;
            memcpy(d->elf, SD_LOAD_FILE, URDOS_SD_LOAD_FILE_AID_LEN);
        }
        return;
    }
    /* Tables C-13 and C-14: the old Security Domain AID, "present for extradition". */
    if (role == URDOS_INSTALL_FOR_EXTRADITION || (role == URDOS_INSTALL_FOR_REGISTRY_UPDATE && x->sd_aid_len != 0u)) {
        if (o.kind == OBJ_DOMAIN && urdos_sd_read(fs, o.sd.associated, &sd)) {
            d->old_sd_len = sd.aid_len;
            memcpy(d->old_sd, sd.aid, sd.aid_len);
        } else if (o.kind == OBJ_LOAD_FILE) {
            d->old_sd_len = o.file.sd_aid_len;
            memcpy(d->old_sd, o.file.sd_aid, d->old_sd_len);
        } else if (o.kind == OBJ_APPLET) {
            d->old_sd_len = o.applet.sd_aid_len;
            memcpy(d->old_sd, o.applet.sd_aid, d->old_sd_len);
        }
    }
}

static size_t lv_put(uint8_t *d, size_t n, const uint8_t *v, size_t len)
{
    d[n++] = (uint8_t)len;
    if (len != 0u) {
        memcpy(&d[n], v, len);
    }
    return n + len;
}

/*
 * The Install Confirmation with a receipt (GPCS v2.4 clause 11.5.3.1, Table 11-13): Table C-12 for [for install],
 * [for make selectable] and both; C-13 for [for extradition]; C-14 for [for registry update]. The operation is done:
 * a receipt that cannot be written dooms the command's transaction, so the operation goes with it.
 */
static urdos_sw install_confirmation(urdos_card *card, const urdos_sd_call *call, urdos_install_role role, const install_data *x,
                                     const delegation *d, urdos_response *resp)
{
    uint8_t data[RECEIPT_DATA_MAX];
    size_t n = 0u;
    size_t out_len = 0u;
    urdos_sw sw;

    switch (role) {
    case URDOS_INSTALL_FOR_INSTALL:
    case URDOS_INSTALL_FOR_INSTALL_AND_MAKE_SELECTABLE:
        n = lv_put(data, n, x->elf, x->elf_len);
        n = lv_put(data, n, x->aid, x->aid_len);
        break;
    case URDOS_INSTALL_FOR_MAKE_SELECTABLE:
        n = lv_put(data, n, d->elf, d->elf_len);
        n = lv_put(data, n, x->aid, x->aid_len);
        break;
    case URDOS_INSTALL_FOR_EXTRADITION:
        n = lv_put(data, n, d->old_sd, d->old_sd_len);
        n = lv_put(data, n, x->aid, x->aid_len);
        n = lv_put(data, n, x->sd_aid, x->sd_aid_len);
        break;
    default:
        /* Table C-14: the Security Domain AIDs "present for extradition", the privileges and parameters as the command had them. */
        n = lv_put(data, n, d->old_sd, (x->sd_aid_len != 0u) ? d->old_sd_len : 0u);
        n = lv_put(data, n, x->aid, x->aid_len);
        n = lv_put(data, n, x->sd_aid, x->sd_aid_len);
        n = lv_put(data, n, x->priv, x->priv_len);
        if (x->params_len >= 0x80u) {
            data[n++] = 0x81u;
        }
        n = lv_put(data, n, x->params, x->params_len);
        break;
    }
    sw = urdos_receipt_confirm(urdos_domain_fs(card, call->platform), d->any, d->generator, data, n, d->token_id, d->token_id_len, resp->buf,
                               call->response_room, &out_len);
    if (sw != URDOS_SW_OK) {
        urdos_tx_doom(urdos_card_tx(card));
        resp->len = 0u;
        return sw;
    }
    resp->len = (uint16_t)out_len;
    return URDOS_SW_OK;
}

/* ---- INSTALL ---- */

static urdos_sw install_whole(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd_call authorised;
    delegation d;
    install_data x;
    parameters p;
    bool built = false;
    urdos_install_role role;
    urdos_sw sw;

    /* GPCS v2.4 clause 11.11.1: any INSTALL ends a personalization session that was there. */
    urdos_sd_personalisation_end(card);
    urdos_sd_personalization_end(card);
    role = urdos_install_role_of(cmd->p1, &built);
    if (role == URDOS_INSTALL_NO_ROLE || !built) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (role == URDOS_INSTALL_FOR_LOAD) {
        return urdos_sd_install_for_load(card, call, cmd, resp);
    }
    /* GPCS v2.4 Table 11-2 (page 157): AUTHENTICATED; ES6's own check for the ISD-P is sd_metadata.c's. */
    if (!urdos_sd_authenticated(call) && role != URDOS_INSTALL_FOR_PERSONALIZATION) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* CIC v2.1 clause 5.8.2.2: "If this mechanism is not supported and a value other than '00' is present in this parameter, '6A86'". */
    if (cmd->p2 != P2_NO_INFORMATION) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * The ISD-A is personalised at manufacture only: INSTALL [for personalization]
     * through it is no role it has, unless it names one of the ISD-A's own ARA-Cs.
     */
    if (role == URDOS_INSTALL_FOR_PERSONALIZATION && call->platform) {
        urdos_ara_env env = urdos_ara_card_env(card);
        uint8_t place = 0u;

        if (!data_read(role, cmd->data, cmd->data_len, &x) || env.platform == NULL || !urdos_ara_find(env.platform, x.aid, x.aid_len, &place)) {
            return URDOS_SW_INCORRECT_P1P2;
        }
    }
    /* CIC v2.1 clause 5.8.2.3: "If the data field is not formatted correctly, a response of '6A80'". */
    if (!data_read(role, cmd->data, cmd->data_len, &x) || !parameters_read(role, x.params, x.params_len, &p)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (role == URDOS_INSTALL_FOR_PERSONALIZATION) {
        if (!reserved_isd_p(&x) && !urdos_sd_authenticated(call)) {
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        return for_personalization(card, call, cmd, resp, &x);
    }
    /* The token and what the receipt will need, both before anything changes. */
    sw = delegated_begins(card, &call, &authorised, cmd, &x, &d);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* GPCS v2.4 clause 11.5.3.1 and CIC v2.1 clause 5.8.2.4: an empty Install Confirmation, its length '00'. */
    if (call->response_room < 1u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (d.delegated) {
        receipt_data_before(card, call, role, &x, &d);
    }
    switch (role) {
    case URDOS_INSTALL_FOR_INSTALL:
        sw = for_install(card, call, &x, &p, false);
        break;
    case URDOS_INSTALL_FOR_INSTALL_AND_MAKE_SELECTABLE:
        sw = for_install(card, call, &x, &p, true);
        break;
    case URDOS_INSTALL_FOR_MAKE_SELECTABLE:
        sw = make_selectable(card, call, &x, &p);
        break;
    case URDOS_INSTALL_FOR_EXTRADITION:
        sw = for_extradition(card, call, &x);
        break;
    case URDOS_INSTALL_FOR_REGISTRY_UPDATE:
        sw = for_registry_update(card, call, &x, &p);
        break;
    default:
        sw = URDOS_SW_INCORRECT_P1P2;
        break;
    }
    if (sw == URDOS_SW_OK && d.delegated) {
        return install_confirmation(card, call, role, &x, &d, resp);
    }
    if (sw == URDOS_SW_OK) {
        resp->buf[0] = 0x00u;
        resp->len = 1u;
    }
    return sw;
}

/*
 * INSTALL (GPCS v2.4 clause 11.5; CIC v2.1 clause 5.8). CIC v2.1 clause 5.8.2.1 (page 50), "bit 8 of this
 * parameter (MSB) may be used to indicate that command chaining is being used ... The implementation shall support
 * this mechanism if it also supports Delegated Management Tokens generated using 2048-bit RSA public keys"; "if
 * the value of this parameter does not otherwise belong to the above list (i.e. ignoring bit 8), a response of
 * '6A86'": checked on every part; the parts put together by core/src/sd_chain.c, the whole command processed once.
 */
urdos_sw urdos_sd_install(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_command whole;
    bool built = false;
    urdos_sw sw;

    resp->len = 0u;
    if (urdos_install_role_of((uint8_t)(cmd->p1 & (uint8_t)~URDOS_SD_CHAIN_MORE), &built) == URDOS_INSTALL_NO_ROLE || !built) {
        urdos_sd_chain_done(card);
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (urdos_sd_chain_take(card, call, cmd, &whole, &sw)) {
        return sw;
    }
    sw = install_whole(card, call, &whole, resp);
    urdos_sd_chain_done(card);
    return sw;
}
