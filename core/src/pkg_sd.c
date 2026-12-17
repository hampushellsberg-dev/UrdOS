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
 * UrdOS: PE-SecurityDomain and PE-RFM (TCA v3.4.1 clauses 8.6 and 8.8): the security domains of
 * a profile, their key sets and its RFM instances, into the objects of core/include/urdos/sd.h.
 *
 * What each part of the two elements comes to: security domain: the instance's AID, privileges and life
 *   cycle state are stored, the privileges as a domain of its kind may hold them (urdos/privilege.h,
 *     design/privileges.md), the AID none of the eUICC's own; its load package and class AID are the
 *     vendor's to choose (clause 8.6.2) and read over, as are an extradite AID, its install parameters
 *     (C9), its system and application parameters, its process data and its control reference template
 *     (the registry and remote application management); sdPersoData and processData into the domain's Data
 *     Store (urdos/sd.h); openPersoData and catTpParameters are read over (no contactless, no CAT_TP).
 *   key: SCP80 key versions '01' to '0F' and key identifiers '01' to '03' (TS 102 225 v19 Annex A.1)
 *     of a key type of GP Card Specification v2.4 Table 11-16 that is used, one component: AES, or
 *     triple DES ('80') at the SCP80 key versions and as key '02' of the DAP key set '11' (TS 102 225
 *     v18.0.0 clause 5.1.2, register page UX-38), a bundle of 16 or 24 octets urdos_sd_des_key_allowed
 *     takes, else bad-values; anything else, single DES included, feature-not-supported and the
 *     installation aborted. keyUsageQualifier and keyAccess are ignored for SCP80 keys (clause 8.6.3).
 *   RFM: stored whole, after its security domain and after the ADF it names.
 *
 * The members of each SEQUENCE are read by their position in the module: one that comes again, or before one it follows,
 * is invalid-request-format, as is a mandatory one that is missing; a tag the SEQUENCE has no member of is
 * invalid-parameter. A primitive value longer than URDOS_DER_WHOLE comes in pieces: a member that is stored is shorter,
 * so its first piece is a value out of range; one that is read over is passed.
 */
#include <string.h>

#include "pkg.h"
#include "sd_key.h"
#include "urdos/domain.h"
#include "urdos/privilege.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"

#define CLASS(tag) (URDOS_DER_FORM(tag) & 0xC0u)
#define UNIVERSAL 0x00u
#define APPLICATION 0x40u
#define CONTEXT 0x80u
#define PRIVATE 0xC0u
#define OCTET_STRING 4u
#define AID_TAG 15u
#define AID_MIN 5u
#define KID 0x02u
#define NONE 0xFFu

/* The levels of member order: the element, the SEQUENCE inside one of its members, a key component. */
enum { LEVEL_ELEMENT = 0, LEVEL_INNER = 1, LEVEL_COMPONENT = 2 };

/* PE-SecurityDomain: its members by their tag numbers, sd-Header [0] being the install's. */
enum { SD_INSTANCE = 1, SD_KEY_LIST = 2, SD_PERSO_DATA = 3, SD_OPEN_PERSO_DATA = 4, SD_CAT_TP_PARAMETERS = 5 };
/* ApplicationInstance: the four AIDs, then the rest. */
enum {
    INSTANCE_LOAD_PACKAGE_AID = 0,
    INSTANCE_CLASS_AID = 1,
    INSTANCE_AID = 2,
    INSTANCE_EXTRADITE_AID = 3,
    INSTANCE_PRIVILEGES = 4,
    INSTANCE_LIFE_CYCLE = 5,
    INSTANCE_C9 = 6,
    INSTANCE_SYSTEM_PARAMETERS = 7,
    INSTANCE_APPLICATION_PARAMETERS = 8,
    INSTANCE_PROCESS_DATA = 9,
    INSTANCE_CONTROL_REFERENCE_TEMPLATE = 10
};
/* KeyObject. */
enum { KEY_USAGE = 0, KEY_ACCESS = 1, KEY_IDENTIFIER = 2, KEY_VERSION = 3, KEY_COUNTER = 4, KEY_COMPONENTS = 5 };
/* A key component, by its tag numbers. */
enum { COMPONENT_TYPE = 0, COMPONENT_DATA = 6, COMPONENT_MAC_LENGTH = 7 };
/* PE-RFM, rfm-header [0] being the install's. */
enum {
    RFM_INSTANCE_AID = 0,
    RFM_SD_AID = 1,
    RFM_TAR_LIST = 2,
    RFM_MSL = 3,
    RFM_UICC_ACCESS = 4,
    RFM_UICC_ADMIN = 5,
    RFM_ADF_ACCESS = 6
};
/* ADFRFMAccess, automatic tags. */
enum { ADF_AID = 0, ADF_ACCESS = 1, ADF_ADMIN = 2 };

#define BIT(position) ((uint16_t)(1u << (position)))
#define INSTANCE_MANDATORY (BIT(INSTANCE_LOAD_PACKAGE_AID) | BIT(INSTANCE_CLASS_AID) | BIT(INSTANCE_AID) | BIT(INSTANCE_PRIVILEGES) | BIT(INSTANCE_C9))
#define KEY_MANDATORY (BIT(KEY_USAGE) | BIT(KEY_IDENTIFIER) | BIT(KEY_VERSION) | BIT(KEY_COMPONENTS))
#define COMPONENT_MANDATORY (BIT(COMPONENT_TYPE) | BIT(COMPONENT_DATA))
#define RFM_MANDATORY (BIT(RFM_INSTANCE_AID) | BIT(RFM_MSL) | BIT(RFM_UICC_ACCESS) | BIT(RFM_UICC_ADMIN))
#define ADF_MANDATORY (BIT(ADF_AID) | BIT(ADF_ACCESS) | BIT(ADF_ADMIN))

static urdos_install_sd *sd_of(urdos_install *install)
{
    return &install->sd;
}

static bool is(const urdos_der_event *event, uint8_t class_bits, uint32_t number)
{
    return CLASS(event->tag) == class_bits && URDOS_DER_NUMBER(event->tag) == number;
}

static urdos_install_order *order_at(urdos_install *install, uint8_t level)
{
    return &sd_of(install)->order[level];
}

static void order_reset(urdos_install *install, uint8_t level)
{
    memset(order_at(install, level), 0, sizeof(urdos_install_order));
}

/* A member begins at its position, in its form: GO, or the end of the installation. */
static urdos_der_verdict member_begins(urdos_install *install, uint8_t level, uint8_t position, bool constructed, const urdos_der_event *event)
{
    urdos_install_order *order = order_at(install, level);

    if (constructed != (event->kind == URDOS_DER_ENTER)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (order->any && position <= order->last) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    order->any = true;
    order->last = position;
    order->seen = (uint16_t)(order->seen | BIT(position));
    return URDOS_DER_GO;
}

/* For a member that may come `count` times in a row from position `first`: the position after the last one while that row goes on, else `first`. */
static uint8_t repeated(urdos_install *install, uint8_t level, uint8_t first, uint8_t count)
{
    const urdos_install_order *order = order_at(install, level);

    return (order->any && order->last >= first && order->last < (uint8_t)(first + count - 1u)) ? (uint8_t)(order->last + 1u) : first;
}

/* A stored primitive value of `min` to `max` octets; a piece is longer than any. */
static bool sized(const urdos_der_event *event, uint32_t min, uint32_t max)
{
    return event->kind == URDOS_DER_VALUE && event->size >= min && event->size <= max;
}

void urdos_pkg_sd_begin(urdos_install *install)
{
    urdos_wipe(sd_of(install), sizeof(install->sd));
    sd_of(install)->member = NONE;
}

void urdos_pkg_sd_element(urdos_install *install)
{
    urdos_install_sd *sd = sd_of(install);
    uint8_t sd_count = sd->sd_count;
    uint8_t rfm_count = sd->rfm_count;

    urdos_wipe(sd, sizeof(*sd));
    sd->sd_count = sd_count;
    sd->rfm_count = rfm_count;
    sd->member = NONE;
    sd->life_cycle = 0x07u; /* lifeCycleState DEFAULT '07' */
}

static urdos_der_verdict stored(urdos_install *install, urdos_fs_error error)
{
    if (error == URDOS_FS_OK) {
        return URDOS_DER_GO;
    }
    return urdos_pkg_give_up(install, (error == URDOS_FS_ERR_FULL) ? URDOS_PE_NOT_ENOUGH_MEMORY
                                      : (error == URDOS_FS_ERR_STORAGE) ? URDOS_PE_MEMORY_FAILURE
                                                                        : URDOS_PE_BAD_VALUES);
}

/* ---- PE-SecurityDomain ---- */

/*
 * What the domain's own STORE DATA answers (core/src/sd_perso.c), as the installation's status
 * (clause 8.11): a DGI or object of a feature the card does not have feature-not-supported, no room
 * not-enough-memory, a storage that failed memory-failure, anything the domain refuses bad-values.
 */
static urdos_der_verdict perso_verdict(urdos_install *install, urdos_sw sw)
{
    switch (sw) {
    case URDOS_SW_OK:
        return URDOS_DER_GO;
    case URDOS_SW_REFERENCED_DATA_NOT_FOUND:
        return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
    case URDOS_SW_NOT_ENOUGH_MEMORY:
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    case URDOS_SW_EXEC_MEMORY_PROBLEM:
    case URDOS_SW_TECHNICAL_PROBLEM:
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    default:
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
}

/* The domain just made as the target of its personalisation: clear values, the platform's domains named for its AID. */
static void perso_target(urdos_install *install, uint8_t domain, urdos_sd_perso_target *t)
{
    memset(t, 0, sizeof(*t));
    t->fs = install->fs;
    t->domain = domain;
    t->issuer = domain == 0u;
    t->other_fs = install->platform_fs;
}

/* GPCS v2.4 Table 11-89: b8 the last block, b5 b4 '01' DGIs. */
#define P1_LAST_DGI 0x88u

/*
 * One STORE DATA command of processData, for the domain just made (TCA v3.4.1 clause 8.7.3: the bytes
 * "contained in a STORE DATA command (Including CLA, INS, P1, P2, L) ... but encryption shall not be used"):
 * processed by the domain itself as one of its own (A29: "processData whole"), the commands of the element one
 * sequence with their block numbers. Another command than STORE DATA is a feature this card does not have.
 */
static urdos_der_verdict process_one(urdos_install *install, urdos_sd_perso *ctx, uint8_t domain, const uint8_t *command, size_t len)
{
    urdos_sd_perso_target t;
    size_t lc;
    urdos_sw sw;

    if (len < 5u || (command[0] & 0x80u) == 0u || command[1] != 0xE2u) {
        return urdos_pkg_give_up(install, (len < 5u) ? URDOS_PE_BAD_VALUES : URDOS_PE_FEATURE_NOT_SUPPORTED);
    }
    lc = command[4];
    /* The data field and, after it, Le or nothing. */
    if (lc == 0u || (len != 5u + lc && len != 6u + lc)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /* GPCS v2.4 clause 11.11.2.2: "the block number coded sequentially from '00' to 'FF'". */
    if (command[3] != ctx->next_block) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    perso_target(install, domain, &t);
    sw = urdos_sd_perso_data(ctx, &t, command[2], &command[5], lc);
    if (sw != URDOS_SW_OK) {
        return perso_verdict(install, sw);
    }
    if ((command[2] & 0x80u) != 0u) {
        urdos_sd_perso_end(ctx);
    } else {
        ctx->next_block = (uint8_t)(command[3] + 1u);
    }
    return URDOS_DER_GO;
}

/*
 * One sdPersoData record (TCA v3.4.1 clause 8.6.4): "Each DGI shall be provided in its own "sdPersoData" record",
 * "The content shall not be encrypted and shall use DGI format", "Only standardised DGIs": a STORE DATA of one block
 * in DGI format to the domain just made, with what that writes (A98: '00CF', '9F70', '0070' with '4F', '7F0D'). Keys
 * come by KeyObject ("Any key or key component with one of these key types shall be defined using "KeyObject"",
 * clause 8.6.3): a '00B9' whose values would follow in the next record is incomplete here and refused.
 */
static urdos_der_verdict perso_record(urdos_install *install, uint8_t domain, const uint8_t *data, size_t len)
{
    urdos_sd_perso ctx;
    urdos_sd_perso_target t;
    uint8_t buf[URDOS_SD_KEY_MAX + URDOS_AES_BLOCK];
    urdos_sw sw;

    if (len == 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    urdos_sd_perso_init(&ctx, buf, (uint16_t)sizeof(buf));
    perso_target(install, domain, &t);
    sw = urdos_sd_perso_data(&ctx, &t, P1_LAST_DGI, data, len);
    urdos_sd_perso_end(&ctx);
    return perso_verdict(install, sw);
}

/* A value of sdPersoData or processData, an OCTET STRING, whole or in pieces: true in *whole when it is all there. */
static urdos_der_verdict gathered(urdos_install *install, const urdos_der_event *event, bool *whole)
{
    urdos_install_sd *sd = sd_of(install);
    bool toolkit = sd->inner == INSTANCE_APPLICATION_PARAMETERS;

    *whole = false;
    if (!(toolkit ? is(event, CONTEXT, 0u) : is(event, UNIVERSAL, URDOS_DER_OCTET_STRING)) || event->kind == URDOS_DER_ENTER) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (event->kind == URDOS_DER_VALUE) {
        if (event->size > URDOS_INSTALL_SD_VALUE_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
        }
        memcpy(sd->value, event->data, event->size);
        sd->value_len = (uint16_t)event->size;
        *whole = true;
        return URDOS_DER_GO;
    }
    if (event->at == 0u) {
        sd->value_len = 0u;
    }
    /* A value longer than the room: the Data Store could not hold it either. */
    if (event->at != sd->value_len || event->size > URDOS_INSTALL_SD_VALUE_MAX - sd->value_len) {
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    }
    memcpy(&sd->value[sd->value_len], event->data, event->size);
    sd->value_len = (uint16_t)(sd->value_len + event->size);
    *whole = event->last;
    return URDOS_DER_GO;
}

/*
 * Whether a TAR is "already assigned on the card for a Toolkit Application instance" (TS 102 226 v19 clause 8.2.1.3.2.7, page
 * 31): a TAR of the issuer domain (TS 101 220 v19 Table D.1, URDOS_DOMAIN_TAR_TABLE) for any but the MNO-SD, whose own those are
 * (it is the issuer domain to the network; a TS.48 MNO-SD lists 'B2 01 00' as its TAR Value), a TAR Value of a domain made
 * before, a TAR of an RFM instance made before. A domain's TAR taken out of its AID is not one of them: two domains at one such
 * TAR, the first made has it, and an RFM instance at it is found before any domain (core/src/ota.c).
 */
static bool tar_assigned(const urdos_fs *fs, const uint8_t tar[3], uint8_t sd_count)
{
    uint32_t value = ((uint32_t)tar[0] << 16) | ((uint32_t)tar[1] << 8) | tar[2];
    bool issuer = false;
    urdos_sd domain;
    urdos_rfm instance;
    uint8_t index;

#define ROW(code, name, format) issuer = issuer || value == (code);
    URDOS_DOMAIN_TAR_TABLE(ROW)
#undef ROW
    if (issuer && sd_count != 0u) {
        return true;
    }
    for (uint8_t i = 0u; i < sd_count; i++) {
        if (urdos_sd_read(fs, i, &domain)) {
            for (uint8_t j = 0u; j < domain.tar_count; j++) {
                if (memcmp(domain.tars[j], tar, 3u) == 0) {
                    return true;
                }
            }
        }
    }
    return urdos_rfm_by_tar(fs, tar, &index, &instance);
}

/*
 * The UICC Toolkit Application specific parameters field of a domain's applicationParameters (TS 102 226 v19 clause
 * 8.2.1.3.2.2.1, page 26): priority, timers, the text length of a menu entry, m menu entries of two octets, channels,
 * the Minimum Security Level's length and MSL, the TAR Value(s) field's length and TARs, the services; "Any additional
 * parameters shall be ignored". The MSL taken is Minimum SPI1 ('01' and one octet of data, clause 8.2.1.3.2.4.1); other
 * MSL Parameters are RFU or proprietary, which this card has none of. A TAR already assigned (tar_assigned), or given
 * twice in the field: refused ("If a TAR Value(s) is already assigned on the card ... the card shall return the Status
 * Word '6A80'", clause 8.2.1.3.2.7).
 */
static urdos_der_verdict toolkit_parameters(urdos_install *install, const uint8_t *p, size_t len)
{
    urdos_install_sd *sd = sd_of(install);
    size_t at;
    size_t msl_len;
    size_t tar_len;

    if (len < 4u || 4u + 2u * (size_t)p[3] + 2u > len) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    at = 4u + 2u * (size_t)p[3] + 1u;
    msl_len = p[at++];
    if (msl_len > len - at - 1u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (msl_len != 0u && (p[at] != 0x01u || msl_len != 2u)) {
        return urdos_pkg_give_up(install, (p[at] == 0x01u) ? URDOS_PE_BAD_VALUES : URDOS_PE_FEATURE_NOT_SUPPORTED);
    }
    sd->msl_len = (uint8_t)msl_len;
    memcpy(sd->msl, &p[at], msl_len);
    at += msl_len;
    tar_len = p[at++];
    if (tar_len % 3u != 0u || tar_len > len - at) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (tar_len > 3u * URDOS_SD_TARS) {
        return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
    }
    sd->tar_count = (uint8_t)(tar_len / 3u);
    memcpy(sd->tars, &p[at], tar_len);
    for (uint8_t k = 0u; k < sd->tar_count; k++) {
        bool twice = false;

        for (uint8_t j = 0u; j < k; j++) {
            twice = twice || memcmp(sd->tars[j], sd->tars[k], 3u) == 0;
        }
        if (twice || tar_assigned(install->fs, sd->tars[k], sd->sd_count)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
    }
    return URDOS_DER_GO;
}

/*
 * The privileges of the instance against what a domain of its kind may hold (urdos_privileges_check):
 * a privilege the card does not support is feature-not-supported, by the table of TCA v3.4.1 clause 8.11 (page 68,
 * "C"): aborted when the element is mandated, else a warning and the privilege "shall be ignored by the eUICC" (page 67),
 * so it is not stored; anything else that does not hold is a value out of its range, bad-values, and the installation
 * aborted ("C2": "should be aborted"). Then the privileges SGP.02 v4.2 Annex C makes "unique within a Profile", against
 * the domains made before it.
 */
static urdos_der_verdict privileges_taken(urdos_install *install, urdos_install_sd *sd)
{
    urdos_privilege_kind kind = (sd->sd_count == 0u) ? URDOS_PRIV_KIND_MNO_SD : URDOS_PRIV_KIND_SSD;
    uint32_t unsupported = 0u;
    urdos_privilege_verdict verdict = urdos_privileges_check(kind, sd->privileges, &unsupported);
    uint8_t index;

    if (verdict == URDOS_PRIV_UNSUPPORTED) {
        char cell = urdos_saip_verdict(install->element, URDOS_PE_FEATURE_NOT_SUPPORTED);

        if ((cell != 'C' && cell != 'c') || install->mandated) {
            return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        urdos_pkg_warn(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        sd->privileges[0] &= (uint8_t)~(unsupported >> 16);
        sd->privileges[1] &= (uint8_t)~(unsupported >> 8);
        sd->privileges[2] &= (uint8_t)~unsupported;
    } else if (verdict != URDOS_PRIV_OK) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    for (index = 0u; index < sd->sd_count; index++) {
        urdos_sd before;

        if (urdos_sd_read(install->fs, index, &before) &&
            (urdos_privileges_value(before.privileges) & urdos_privileges_value(sd->privileges) & URDOS_PRIV_UNIQUE_IN_PROFILE) != 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /*
         * SGP.02 v4.3 Table 233's "***": Token Verification and Receipt Generation are the MNO-SD's "if the Delegated
         * Management privilege is used in the Profile"; a domain that keeps Delegated Management beside an MNO-SD without
         * both is refused.
         */
        if (index == 0u && urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT) &&
            urdos_sd_read(install->fs, index, &before) &&
            !urdos_privilege_held(before.privileges, (uint32_t)URDOS_PRIV_TOKEN_VERIFICATION | (uint32_t)URDOS_PRIV_RECEIPT_GENERATION)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
    }
    return URDOS_DER_GO;
}

/*
 * Whether a domain on the path from `at` to the root of its hierarchy (a domain associated with itself) holds Authorized
 * Management; `self` is the index the new domain takes (associated with itself: no ancestor). Bounded by the number of
 * domains; a record that does not read is an ancestor that may hold it.
 */
static bool am_above(const urdos_fs *fs, uint8_t at, uint8_t self)
{
    urdos_sd above;

    for (uint8_t step = 0u; step < URDOS_SD_MAX && at != self; step++) {
        if (!urdos_sd_read(fs, at, &above) || urdos_privilege_held(above.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT)) {
            return true;
        }
        if (above.associated == at) {
            return false;
        }
        at = above.associated;
    }
    return at != self;
}

static urdos_der_verdict instance_ends(urdos_install *install)
{
    urdos_install_sd *sd = sd_of(install);
    urdos_sd record;
    uint8_t index;

    if ((order_at(install, LEVEL_INNER)->seen & INSTANCE_MANDATORY) != INSTANCE_MANDATORY) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (sd->sd_count >= URDOS_SD_MAX) {
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    }
    /*
     * Two security domains of one AID; the AID of the ISD-A, which is the platform's and no profile's; or an AID
     * of the eUICC's own domains, the ISD-R's, the ECASD's or an ISD-P's (urdos_domain_aid_reserved).
     */
    if (urdos_sd_by_aid(install->fs, sd->aid, sd->aid_len, &index) ||
        (install->platform_fs != NULL && urdos_sd_by_aid(install->platform_fs, sd->aid, sd->aid_len, &index)) ||
        urdos_domain_aid_reserved(sd->aid, sd->aid_len)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (privileges_taken(install, sd) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    memset(&record, 0, sizeof(record));
    /*
     * The domain it is associated with (GPCS v2.4 clause 7.2; TCA v3.4.1 clause 8.7.3, pages 61 and
     * 62): none named, the MNO-SD ("associated to the MNO-SD by default"); its own AID, itself (TCA
     * v3.4 test case 8.2.6.8); another, one made before it, by its AID. "For the MNO-SD instance, no
     * value shall be provided": its own AID is taken all the same (UX-97). "An application (or SD)
     * shall only be associated to an SD in Life Cycle State PERSONALIZED", else "invalid-parameter"
     * and the installation aborted; an AID that names no domain made before it is answered the same.
     */
    if (sd->sd_count == 0u) {
        if (sd->extradite_len != 0u && (sd->extradite_len != sd->aid_len || memcmp(sd->extradite, sd->aid, sd->aid_len) != 0)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
        record.associated = 0u;
    } else {
        urdos_sd to;

        if (sd->extradite_len == 0u) {
            record.associated = 0u;
        } else if (sd->extradite_len == sd->aid_len && memcmp(sd->extradite, sd->aid, sd->aid_len) == 0) {
            record.associated = sd->sd_count;
        } else if (!urdos_sd_by_aid(install->fs, sd->extradite, sd->extradite_len, &record.associated) || record.associated >= sd->sd_count) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
        if (record.associated == sd->sd_count ? sd->life_cycle != URDOS_SD_PERSONALIZED
                                              : !urdos_sd_read(install->fs, record.associated, &to) || to.life_cycle != URDOS_SD_PERSONALIZED) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
    }
    /*
     * CIC-03: CIC v2.1 clause 3.3.3 (page 30), "If a personalized SD has the Authorized Management
     * privilege (AM), then none of its ancestor SDs (following the path to the root of the
     * hierarchy) has the AM privilege". A domain is made after those it is associated with and before any below it,
     * so its ancestors are all there and it has no descendant yet: the rule's converse ("no personalized
     * SD found in its descendants") is this same check when a later domain is made. The page gives no
     * status for a package: invalid-parameter, as an association against clause 8.7.3's rule.
     */
    if (sd->life_cycle == URDOS_SD_PERSONALIZED && urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT) &&
        sd->sd_count != 0u && am_above(install->fs, record.associated, sd->sd_count)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    record.msl_len = sd->msl_len;
    memcpy(record.msl, sd->msl, sizeof(record.msl));
    record.tar_count = sd->tar_count;
    memcpy(record.tars, sd->tars, sizeof(record.tars));
    record.aid_len = sd->aid_len;
    memcpy(record.aid, sd->aid, sd->aid_len);
    memcpy(record.privileges, sd->privileges, 3u);
    record.life_cycle = sd->life_cycle;
    if (stored(install, urdos_sd_create(install->fs, sd->sd_count, &record)) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    sd->sd_count++;
    sd->instance_done = true;
    /*
     * The processData of the instance, now that its domain is there: one sequence of the domain's own STORE DATA, its
     * values gathered in the element's value buffer, free while the commands run. A sequence the last command did not
     * end is an incomplete one.
     */
    {
        urdos_sd_perso ctx;
        urdos_der_verdict verdict = URDOS_DER_GO;

        urdos_sd_perso_init(&ctx, sd->value, (uint16_t)sizeof(sd->value));
        for (size_t at = 0u; verdict == URDOS_DER_GO && at + 2u <= sd->pending_len;) {
            size_t len = ((size_t)sd->pending[at] << 8) | sd->pending[at + 1u];

            verdict = process_one(install, &ctx, (uint8_t)(sd->sd_count - 1u), &sd->pending[at + 2u], len);
            at += 2u + len;
        }
        if (verdict == URDOS_DER_GO && (ctx.in_part || ctx.plan.filled < ctx.plan.count)) {
            verdict = urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        urdos_sd_perso_end(&ctx);
        urdos_wipe(sd->pending, sizeof(sd->pending));
        sd->pending_len = 0u;
        if (verdict != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
    }
    return URDOS_DER_GO;
}

/*
 * A KeyObject of RSA or ECC components, or an AES key of CIC v2.1 Table 4-2's versions ('70' to '7F' but the
 * CASD's '74'), as a key record (A23): the components checked by the crypto library as PUT KEY checks them
 * (core/src/sd_key.c), its keyUsageQualifier and keyAccess (DEFAULT '00', clause 8.6.3) with it. A version or a
 * key this card does not keep is "not supported by the eUICC": feature-not-supported, the installation aborted.
 */
static urdos_der_verdict record_ends(urdos_install *install, uint8_t domain)
{
    urdos_install_sd *sd = sd_of(install);
    urdos_sd_record *r = &sd->record;
    urdos_sd me;
    urdos_sw sw;

    r->version = sd->key_version;
    r->id = sd->key_id;
    r->count = sd->components;
    r->attr = sd->attr;
    r->attr.access_given = 1u;
    /*
     * TCA v3.4.1 clause 8.6.3, keyAccess and keyUsageQualifier "shall be ignored by the eUICC when the
     * KeyObject transports such keys", SCP81's among them ('40' to '4F'): the default access, no usage.
     */
    if (sd->key_version >= URDOS_SD_SCP81_FIRST && sd->key_version <= URDOS_SD_SCP81_LAST) {
        r->attr.access = urdos_sd_key_default_access(sd->key_version);
        r->attr.usage_len = 0u;
    }
    if (!urdos_sd_record_version(sd->key_version) || sd->key_id == 0u || sd->key_id > 0x7Fu) {
        sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    } else if (!urdos_sd_read(install->fs, domain, &me)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    } else {
        sw = urdos_sd_key_check(r);
        if (sw == URDOS_SW_OK) {
            sw = urdos_sd_key_attributes_check(&me, r->version, &r->attr);
        }
        if (sw == URDOS_SW_OK) {
            sw = urdos_sd_record_keep(NULL, install->fs, domain, r, true, URDOS_SD_KEEP_ADD, 0u);
        }
    }
    urdos_wipe(r, sizeof(*r));
    urdos_wipe(&sd->key, sizeof(sd->key));
    return perso_verdict(install, sw);
}

static urdos_der_verdict key_ends(urdos_install *install)
{
    urdos_install_sd *sd = sd_of(install);
    urdos_key_type_use use = urdos_gp_key_type_use(sd->key.type);
    urdos_sd_keyset set;
    urdos_der_verdict verdict;
    bool counter = (order_at(install, LEVEL_INNER)->seen & BIT(KEY_COUNTER)) != 0u;
    bool existed;
    uint8_t length = sd->key.len;
    uint8_t domain = (uint8_t)(sd->sd_count - 1u);

    if ((order_at(install, LEVEL_INNER)->seen & KEY_MANDATORY) != KEY_MANDATORY || sd->components == 0u || sd->gathering) {
        urdos_wipe(&sd->key, sizeof(sd->key));
        urdos_wipe(&sd->record, sizeof(sd->record));
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* UX-97: a DES key ('80', '82' to '84', 16 or 24 octets) the card has no use for is left out, and the installation goes on. */
    if (sd->components == 1u && (length == 16u || length == 24u) && sd->key.type >= URDOS_SD_DES_TYPE && sd->key.type <= 0x84u &&
        sd->key.type != 0x81u && !(sd->key.type == URDOS_SD_DES_TYPE && urdos_sd_des_key_allowed(sd->key_version, sd->key_id, sd->key.data, length))) {
        urdos_wipe(&sd->key, sizeof(sd->key));
        urdos_wipe(&sd->record, sizeof(sd->record));
        return URDOS_DER_GO;
    }
    /* A23: a key of the records' versions (CIC v2.1 Table 4-2), or of several components, is a key record. */
    if (sd->components != 1u || urdos_sd_record_version(sd->key_version)) {
        return record_ends(install, domain);
    }
    urdos_wipe(&sd->record, sizeof(sd->record));
    /* Taken: ids '01' to '03' of the versions '01' to '0F' (TS 102 225 v19 A.1), '30' to '3F' (CIC v2.1 Table 4-1), '11'. */
    /* Any other "is not supported" and "shall be aborted" (TCA clause 8.6.3), mandated or not. */
    /*
     * SCP03's key sets are AES keys alone (Amendment D v1.1.2 Table 6-1). A triple DES key ('80') of an SCP80
     * key set or key '02' of the DAP set '11', a bundle urdos_sd_des_key_allowed takes (16 or 24 octets; TS
     * 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1), else bad-values; what the card has no use for went above.
     */
    if (!urdos_sd_keyset_version(sd->key_version) || sd->key_id == 0u || sd->key_id > URDOS_SD_KEYS || use != URDOS_KEY_TYPE_USED ||
        (sd->key.type != URDOS_SD_AES_TYPE &&
         !(sd->key.type == URDOS_SD_DES_TYPE && ((sd->key_version >= URDOS_SD_SCP80_FIRST && sd->key_version <= URDOS_SD_SCP80_LAST) ||
                                                 (sd->key_version == URDOS_SD_DAP_VERSION && sd->key_id == 2u))))) {
        urdos_wipe(&sd->key, sizeof(sd->key));
        return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
    }
    if (sd->key.type == URDOS_SD_DES_TYPE) {
        if (!urdos_sd_des_key_allowed(sd->key_version, sd->key_id, sd->key.data, length)) {
            urdos_wipe(&sd->key, sizeof(sd->key));
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        sd->key.mac_len = 0u;
    } else if ((length != 16u && length != 24u && length != 32u)
        || (sd->key_id == KID && !urdos_sd_scp03_version(sd->key_version) && sd->key.mac_len != 4u && sd->key.mac_len != 8u)) {
        urdos_wipe(&sd->key, sizeof(sd->key));
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /*
     * Clause 8.6.3 (page 56), "keyAccess and keyUsageQualifier fields shall be ignored by the eUICC when the
     * KeyObject transports such keys" (SCP80's and SCP81's); for the others keyAccess is kept with the key (GPCS
     * v2.4 Table 11-19: '00', '01', '02', 'FF'; an RFU or proprietary value is out of range, bad-values) and
     * decides who may use it (core/src/domain.c key_set, core/src/sd_install.c's DAP set '11'). keyUsageQualifier
     * stays ignored: "may be ignored where the key usage is implicitly defined by key version and index".
     */
    if (!(sd->key_version >= URDOS_SD_SCP80_FIRST && sd->key_version <= URDOS_SD_SCP80_LAST) && sd->attr.access_given != 0u) {
        if (sd->attr.access > URDOS_SD_ACCESS_APPLICATIONS && sd->attr.access != 0xFFu) {
            urdos_wipe(&sd->key, sizeof(sd->key));
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        sd->key.attr.access = sd->attr.access;
        sd->key.attr.access_given = 1u;
    }
    /*
     * keyCounterValue is "the initial counter associated for that keyset", absent the protocol's default, for SCP80 zero
     * (clause 8.6.3): any key of the set may carry it, and two keys that carry different ones are a value out of range.
     */
    existed = urdos_sd_keyset_read(install->fs, domain, sd->key_version, &set);
    if (counter && ((sd->counters_given >> sd->key_version) & 1u) != 0u && memcmp(set.counter, sd->counter, URDOS_SD_COUNTER) != 0) {
        urdos_wipe(&set, sizeof(set));
        urdos_wipe(&sd->key, sizeof(sd->key));
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    urdos_wipe(&set, sizeof(set));
    /* "Each key to be personalised must be listed only once": a key identifier twice in a version is a value out of range. */
    verdict = stored(install, urdos_sd_key_put(install->fs, domain, sd->key_version, sd->key_id, &sd->key, counter ? sd->counter : NULL));
    urdos_wipe(&sd->key, sizeof(sd->key));
    if (verdict == URDOS_DER_GO && counter && existed && ((sd->counters_given >> sd->key_version) & 1u) == 0u
        && !urdos_sd_counter_write(install->fs, domain, sd->key_version, sd->counter)) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    if (counter) {
        sd->counters_given |= UINT64_C(1) << sd->key_version;
    }
    return verdict;
}

static urdos_der_verdict sd_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (CLASS(event->tag) != CONTEXT || number < SD_INSTANCE || number > SD_CAT_TP_PARAMETERS) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (member_begins(install, LEVEL_ELEMENT, (uint8_t)number, true, event) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    sd->member = (uint8_t)number;
    if (number == SD_INSTANCE) {
        order_reset(install, LEVEL_INNER);
        sd->inner = NONE;
        sd->extradite_len = 0u;
        sd->msl_len = 0u;
        sd->tar_count = 0u;
        sd->pending_len = 0u;
        return URDOS_DER_GO;
    }
    if (number == SD_KEY_LIST) {
        /* The instance is mandatory and comes first: the keys are its keys. */
        if (!sd->instance_done) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        sd->keys = 0u;
        return URDOS_DER_GO;
    }
    if (number == SD_PERSO_DATA) {
        /* SD personalisation (clause 8.6.4): the domain's DGIs, after its instance. */
        if (!sd->instance_done) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return URDOS_DER_GO;
    }
    /*
     * TCA v3.4.1 clauses 8.6.6 and 8.6.7 (page 58), "Only the PE-SecurityDomain that instantiates the
     * MNO-SD may include the "openPersoData" parameter, this parameter is forbidden for the other Security
     * Domains", and the same of "catTpParameters": in another domain's element, invalid-parameter (the
     * page names no status). The MNO-SD is the first domain made, index 0, so its element has made one.
     * catTpParameters is read over; openPersoData is entered for its members (opi_member).
     */
    if (sd->sd_count != 1u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (number == SD_OPEN_PERSO_DATA) {
        return URDOS_DER_GO;
    }
    sd->member = NONE;
    return URDOS_DER_SKIP;
}

/*
 * openPersoData's members (TCA v3.4.1 clause 8.6.6, page 58): "If the eUICC doesn't support the Restrict parameter and
 * this parameter is present in the Profile Package, the error code feature-not-supported shall be returned and the
 * installation of the Profile Package shall be aborted by the eUICC". The card has no Restrict of the OPEN (GPCS v2.4
 * Table 11-53; core/src/sd_install.c refuses 'D9' at INSTALL [for registry update]): restrictParameter [PRIVATE 25] is
 * feature-not-supported. contactlessProtocolParameters (an OCTET STRING, untagged: the SEQUENCE has a tag of its own, so
 * no automatic tags) are the contactless interface's, which the card has not (X1): read over. Nothing else is a member.
 */
static urdos_der_verdict opd_member(urdos_install *install, const urdos_der_event *event)
{
    if (is(event, PRIVATE, 25u)) {
        return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
    }
    if (is(event, UNIVERSAL, URDOS_DER_OCTET_STRING)) {
        return (event->kind == URDOS_DER_ENTER) ? URDOS_DER_SKIP : URDOS_DER_GO;
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
}

static urdos_der_verdict instance_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint8_t position;

    if (is(event, APPLICATION, AID_TAG)) {
        position = repeated(install, LEVEL_INNER, INSTANCE_LOAD_PACKAGE_AID, 4u);
        if (member_begins(install, LEVEL_INNER, position, false, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        if (!sized(event, AID_MIN, URDOS_SD_AID_MAX)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /* instanceAID is the third; the load package and class AID before it are the vendor's (clause 8.6.2). */
        if (position == INSTANCE_AID) {
            memcpy(sd->aid, event->data, event->size);
            sd->aid_len = (uint8_t)event->size;
        } else if (position == INSTANCE_EXTRADITE_AID) {
            memcpy(sd->extradite, event->data, event->size);
            sd->extradite_len = (uint8_t)event->size;
        }
        return URDOS_DER_GO;
    }
    if (is(event, CONTEXT, 2u) || is(event, CONTEXT, 3u)) {
        bool privileges = is(event, CONTEXT, 2u);

        position = privileges ? INSTANCE_PRIVILEGES : INSTANCE_LIFE_CYCLE;
        if (member_begins(install, LEVEL_INNER, position, false, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        /*
         * The life cycle state is one octet. Privileges are three (GP Card Specification v2.4 clause 11.1.2) or one: their
         * coding is that of INSTALL [for install] (TCA v3.4.1 clause 8.7.3, page 61), whose Table 11-43 has "'01', '03'"
         * (clause 11.5.2.3.2, page 191), one octet extended by the defaults of clause 6.6.2 (urdos_privileges_extend).
         * This instance is the MNO-SD when no domain was made before it (clause 8.6.2, page 55).
         */
        if (privileges ? !sized(event, 1u, 3u) || event->size == 2u : !sized(event, 1u, 1u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (privileges && event->size == 1u) {
            urdos_privileges_extend((sd->sd_count == 0u) ? URDOS_PRIV_KIND_MNO_SD : URDOS_PRIV_KIND_SSD, event->data[0], sd->privileges);
        } else if (privileges) {
            memcpy(sd->privileges, event->data, 3u);
        } else {
            sd->life_cycle = event->data[0];
        }
        return URDOS_DER_GO;
    }
    /* processData (clause 8.7.3): its commands kept for the domain, which is made at the instance's end. */
    if (is(event, UNIVERSAL, URDOS_DER_SEQUENCE)) {
        if (member_begins(install, LEVEL_INNER, INSTANCE_PROCESS_DATA, true, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        sd->pending_len = 0u;
        sd->inner = INSTANCE_PROCESS_DATA;
        return URDOS_DER_GO;
    }
    /* applicationParameters: its UICC Toolkit Application specific parameters field; its access parameters read over. */
    if (is(event, PRIVATE, 10u)) {
        if (member_begins(install, LEVEL_INNER, INSTANCE_APPLICATION_PARAMETERS, true, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        sd->inner = INSTANCE_APPLICATION_PARAMETERS;
        return URDOS_DER_GO;
    }
    /*
     * What is read over: the install parameters, the system and application parameters, the template.
     * applicationSpecificParametersC9 stays read over, neither checked against CIC v2.1 Table 3-4 nor kept:
     * the workstation path (tools/upp2prov.py, urdos-mkimage) has to write the same image and keeps none, and
     * the test profiles carry values that are no Table 3-4 ('81 01 00', the runtime's package fuzz target).
     */
    if (is(event, PRIVATE, 9u)) {
        return member_begins(install, LEVEL_INNER, INSTANCE_C9, false, event);
    }
    if (is(event, PRIVATE, 15u) || is(event, CONTEXT, 16u)) {
        position = is(event, PRIVATE, 15u) ? INSTANCE_SYSTEM_PARAMETERS : INSTANCE_CONTROL_REFERENCE_TEMPLATE;
        return (member_begins(install, LEVEL_INNER, position, true, event) == URDOS_DER_GO) ? URDOS_DER_SKIP : URDOS_DER_STOP;
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
}

static urdos_der_verdict key_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint8_t position;

    if (is(event, UNIVERSAL, URDOS_DER_SEQUENCE)) {
        if (member_begins(install, LEVEL_INNER, KEY_COMPONENTS, true, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        sd->components = 0u;
        return URDOS_DER_GO;
    }
    if (is(event, CONTEXT, 21u)) {
        position = KEY_USAGE;
    } else if (is(event, CONTEXT, 22u)) {
        position = KEY_ACCESS;
    } else if (is(event, CONTEXT, 2u)) {
        position = KEY_IDENTIFIER;
    } else if (is(event, CONTEXT, 3u)) {
        position = KEY_VERSION;
    } else if (is(event, CONTEXT, 5u)) {
        position = KEY_COUNTER;
    } else {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (member_begins(install, LEVEL_INNER, position, false, event) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    switch (position) {
    case KEY_USAGE:
        /*
         * keyUsageQualifier (SIZE (1..2)) and keyAccess (SIZE (1)): ignored for SCP80 keys
         * (clause 8.6.3); kept with a key record, as PUT KEY's Extended Format keeps them.
         */
        if (!sized(event, 1u, 2u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        sd->attr.usage_len = (uint8_t)event->size;
        memcpy(sd->attr.usage, event->data, event->size);
        return URDOS_DER_GO;
    case KEY_ACCESS:
        if (!sized(event, 1u, 1u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        sd->attr.access = event->data[0];
        sd->attr.access_given = 1u;
        return URDOS_DER_GO;
    case KEY_COUNTER:
        /* keyCounterValue: the set's counter; an SCP80 counter is 5 octets (TS 102 225 v19 clause 5.1.0, the command packet). */
        if (!sized(event, URDOS_SD_COUNTER, URDOS_SD_COUNTER)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(sd->counter, event->data, URDOS_SD_COUNTER);
        return URDOS_DER_GO;
    default:
        if (!sized(event, 1u, 1u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (position == KEY_IDENTIFIER) {
            sd->key_id = event->data[0];
        } else {
            sd->key_version = event->data[0];
        }
        return URDOS_DER_GO;
    }
}

static urdos_der_verdict component_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (CLASS(event->tag) != CONTEXT || (number != COMPONENT_TYPE && number != COMPONENT_DATA && number != COMPONENT_MAC_LENGTH)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (member_begins(install, LEVEL_COMPONENT, (uint8_t)number, false, event) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    if (number == COMPONENT_TYPE || number == COMPONENT_DATA) {
        urdos_sd_component *c = &sd->record.c[sd->components - 1u];

        /*
         * keyType: one octet, or 'FF' and one (GP v2.4 clause 11.1.8), the extended format
         * refused. keyData: an AES key of up to 32 octets into the key set's key; any component
         * into the key record, up to 256 octets (an RSA modulus of 2048 bits, in pieces past 255).
         */
        if (event->kind == URDOS_DER_VALUE && event->size == 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (number == COMPONENT_TYPE) {
            if (!sized(event, 1u, 1u)) {
                return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
            }
            sd->key.type = (sd->components == 1u) ? event->data[0] : sd->key.type;
            c->type = event->data[0];
            return URDOS_DER_GO;
        }
        /* An AES key longer than any (32): not supported (Table 11-16: "16, 24, or 32-byte keys"). */
        if (c->type == URDOS_SD_AES_TYPE && event->length > URDOS_SD_KEY_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        if (event->kind == URDOS_DER_PIECE) {
            if (event->at != 0u || event->size > URDOS_SD_VALUES_MAX - sd->record.values_len || event->length > URDOS_SD_COMPONENT_MAX) {
                return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
            }
            /* The first piece may be the whole value (the reader gives one longer than URDOS_DER_WHOLE as a piece). */
            sd->gathering = !event->last;
        } else if (event->size > URDOS_SD_COMPONENT_MAX || event->size > URDOS_SD_VALUES_MAX - sd->record.values_len) {
            return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        c->at = sd->record.values_len;
        c->len = (uint16_t)event->size;
        memcpy(&sd->record.values[sd->record.values_len], event->data, event->size);
        sd->record.values_len = (uint16_t)(sd->record.values_len + event->size);
        sd->record.count = sd->components;
        if (sd->components == 1u && event->kind == URDOS_DER_VALUE && event->size <= URDOS_SD_KEY_MAX) {
            memcpy(sd->key.data, event->data, event->size);
            sd->key.len = (uint8_t)event->size;
        }
        return URDOS_DER_GO;
    }
    /* macLength UInt8, INTEGER (0..255): '00' to '7F', or '00' and '80' to 'FF' (ITU-T X.690 (02/2021) clause 8.3). */
    if (!sized(event, 1u, 2u) || (event->size == 1u && event->data[0] >= 0x80u) || (event->size == 2u && (event->data[0] != 0u || event->data[1] < 0x80u))) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    sd->key.mac_len = event->data[event->size - 1u];
    return URDOS_DER_GO;
}

static urdos_der_verdict sd_leaves(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint8_t member = sd->member;

    switch (event->depth) {
    case 2u:
        sd->member = NONE;
        if (member == SD_INSTANCE) {
            return instance_ends(install);
        }
        /* keyList (SIZE (1..MAX)). */
        return (member == SD_KEY_LIST && sd->keys == 0u) ? urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT) : URDOS_DER_GO;
    case 3u:
        /* The end of processData or applicationParameters, inside the instance; else of a KeyObject. */
        if (member == SD_INSTANCE) {
            sd->inner = NONE;
            return URDOS_DER_GO;
        }
        return key_ends(install);
    case 5u:
        return ((order_at(install, LEVEL_COMPONENT)->seen & COMPONENT_MANDATORY) == COMPONENT_MANDATORY)
                   ? URDOS_DER_GO
                   : urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    default:
        return URDOS_DER_GO;
    }
}

urdos_der_verdict urdos_pkg_sd_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);

    bool whole = false;
    bool perso = event->depth == 3u && sd->member == SD_PERSO_DATA;
    bool in_instance = event->depth == 4u && sd->member == SD_INSTANCE;
    bool process = in_instance && sd->inner == INSTANCE_PROCESS_DATA;
    bool toolkit = in_instance && sd->inner == INSTANCE_APPLICATION_PARAMETERS;

    if (toolkit && event->kind != URDOS_DER_LEAVE && !is(event, CONTEXT, 0u)) {
        /* uiccAccessApplicationSpecificParametersField and the administrative one: no domain's here. */
        return (event->kind == URDOS_DER_ENTER) ? URDOS_DER_SKIP : URDOS_DER_GO;
    }
    if (event->kind != URDOS_DER_LEAVE && (perso || process || toolkit)) {
        if (gathered(install, event, &whole) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        if (!whole) {
            return URDOS_DER_GO;
        }
        if (toolkit) {
            return toolkit_parameters(install, sd->value, sd->value_len);
        }
        if (perso) {
            /* "Each DGI shall be provided in its own sdPersoData record" (clause 8.6.4), into the domain just made. */
            return perso_record(install, (uint8_t)(sd->sd_count - 1u), sd->value, sd->value_len);
        }
        if (sd->value_len > URDOS_INSTALL_SD_PENDING_MAX - sd->pending_len - 2u || sd->pending_len + 2u > URDOS_INSTALL_SD_PENDING_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
        }
        sd->pending[sd->pending_len] = (uint8_t)(sd->value_len >> 8);
        sd->pending[sd->pending_len + 1u] = (uint8_t)sd->value_len;
        memcpy(&sd->pending[sd->pending_len + 2u], sd->value, sd->value_len);
        sd->pending_len = (uint16_t)(sd->pending_len + 2u + sd->value_len);
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
        /* The rest of a key component's keyData: appended to the record's values. */
        if (sd->gathering && sd->components != 0u) {
            urdos_sd_component *c = &sd->record.c[sd->components - 1u];

            if (event->at != c->len || event->size > URDOS_SD_VALUES_MAX - sd->record.values_len || c->len + event->size > URDOS_SD_COMPONENT_MAX) {
                return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
            }
            memcpy(&sd->record.values[sd->record.values_len], event->data, event->size);
            sd->record.values_len = (uint16_t)(sd->record.values_len + event->size);
            c->len = (uint16_t)(c->len + event->size);
            sd->gathering = !event->last;
        }
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return sd_leaves(install, event);
    }
    switch (event->depth) {
    case 2u:
        return sd_member(install, event);
    case 3u:
        if (sd->member == SD_INSTANCE) {
            return instance_member(install, event);
        }
        if (sd->member == SD_OPEN_PERSO_DATA) {
            return opd_member(install, event);
        }
        /* keyList: KeyObjects. */
        if (!is(event, UNIVERSAL, URDOS_DER_SEQUENCE) || event->kind != URDOS_DER_ENTER) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        sd->keys++;
        order_reset(install, LEVEL_INNER);
        sd->components = 0u;
        sd->key_id = 0u;
        sd->key_version = 0u;
        urdos_wipe(&sd->key, sizeof(sd->key));
        urdos_wipe(&sd->record, sizeof(sd->record));
        memset(&sd->attr, 0, sizeof(sd->attr));
        sd->gathering = false;
        sd->key.mac_len = 8u; /* macLength DEFAULT 8 */
        return URDOS_DER_GO;
    case 4u:
        return key_member(install, event);
    case 5u:
        /* keyCompontents: one component of an AES key, up to five of an RSA or ECC key. */
        if (!is(event, UNIVERSAL, URDOS_DER_SEQUENCE) || event->kind != URDOS_DER_ENTER) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (sd->components >= URDOS_SD_COMPONENTS_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        sd->components++;
        order_reset(install, LEVEL_COMPONENT);
        return URDOS_DER_GO;
    case 6u:
        return component_member(install, event);
    default:
        return URDOS_DER_GO;
    }
}

urdos_der_verdict urdos_pkg_sd_ends(urdos_install *install)
{
    /* The instance is mandatory. */
    return sd_of(install)->instance_done ? URDOS_DER_GO : urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
}

/* ---- PE-RFM ---- */

static urdos_der_verdict domain_from(urdos_install *install, urdos_access_domain *domain, const urdos_der_event *event)
{
    urdos_access_domain_check check;

    /* A parameter with more data than any row of the table has is a value out of range, whatever its parameter. */
    if (!sized(event, 1u, URDOS_ACCESS_DOMAIN_MAX)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    check = urdos_access_domain_check_of(event->data, (uint8_t)event->size);
    if (check == URDOS_ACCESS_DOMAIN_NOT_TAKEN) {
        /*
         * An access domain the card does not take: the table of clause 8.11, RFM Parameters: the installation ends when the
         * element is mandated; otherwise it is skipped with a warning. Nothing of it is stored before its end.
         */
        return urdos_pkg_answer(install, URDOS_PE_FEATURE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    if (check != URDOS_ACCESS_DOMAIN_TAKEN) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    domain->len = (uint8_t)event->size;
    memcpy(domain->value, event->data, event->size);
    return URDOS_DER_GO;
}

static urdos_der_verdict rfm_member(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint8_t position;

    if (is(event, APPLICATION, AID_TAG)) {
        position = repeated(install, LEVEL_ELEMENT, RFM_INSTANCE_AID, 2u);
        if (member_begins(install, LEVEL_ELEMENT, position, false, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        if (!sized(event, AID_MIN, URDOS_SD_AID_MAX)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (position == RFM_INSTANCE_AID) {
            memcpy(sd->rfm.aid, event->data, event->size);
            sd->rfm.aid_len = (uint8_t)event->size;
        } else {
            memcpy(sd->rfm_sd_aid, event->data, event->size);
            sd->rfm_sd_len = (uint8_t)event->size;
        }
        return URDOS_DER_GO;
    }
    if (is(event, CONTEXT, 0u)) {
        /* tarList [0]: rfm-header, also [0], was the install's. */
        if (member_begins(install, LEVEL_ELEMENT, RFM_TAR_LIST, true, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        sd->member = RFM_TAR_LIST;
        sd->entries = 0u;
        return URDOS_DER_GO;
    }
    if (is(event, CONTEXT, 1u)) {
        if (member_begins(install, LEVEL_ELEMENT, RFM_MSL, false, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        if (!sized(event, 1u, 1u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        sd->rfm.msl = event->data[0];
        return URDOS_DER_GO;
    }
    if (is(event, UNIVERSAL, OCTET_STRING)) {
        position = repeated(install, LEVEL_ELEMENT, RFM_UICC_ACCESS, 2u);
        if (member_begins(install, LEVEL_ELEMENT, position, false, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        return domain_from(install, (position == RFM_UICC_ACCESS) ? &sd->rfm.uicc_access : &sd->rfm.uicc_admin, event);
    }
    if (is(event, UNIVERSAL, URDOS_DER_SEQUENCE)) {
        if (member_begins(install, LEVEL_ELEMENT, RFM_ADF_ACCESS, true, event) != URDOS_DER_GO) {
            return URDOS_DER_STOP;
        }
        sd->member = RFM_ADF_ACCESS;
        order_reset(install, LEVEL_INNER);
        return URDOS_DER_GO;
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
}

static urdos_der_verdict rfm_inner(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (sd->member == RFM_TAR_LIST) {
        if (!is(event, UNIVERSAL, OCTET_STRING)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (!sized(event, 3u, 3u)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (sd->rfm.tar_count >= URDOS_RFM_TARS) {
            return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
        }
        memcpy(sd->rfm.tars[sd->rfm.tar_count], event->data, 3u);
        sd->rfm.tar_count++;
        sd->entries++;
        return URDOS_DER_GO;
    }
    /* ADFRFMAccess. */
    if (CLASS(event->tag) != CONTEXT || number > ADF_ADMIN) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (member_begins(install, LEVEL_INNER, (uint8_t)number, false, event) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    if (number == ADF_AID) {
        if (!sized(event, AID_MIN, URDOS_SD_AID_MAX)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(sd->rfm.adf_aid, event->data, event->size);
        sd->rfm.adf_aid_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    }
    return domain_from(install, (number == ADF_ACCESS) ? &sd->rfm.adf_access : &sd->rfm.adf_admin, event);
}

urdos_der_verdict urdos_pkg_rfm_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_sd *sd = sd_of(install);

    if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_LEAVE) {
        uint8_t member = sd->member;

        sd->member = NONE;
        /* tarList (SIZE (1..MAX)), and ADFRFMAccess whole. */
        if ((member == RFM_TAR_LIST && sd->entries == 0u)
            || (member == RFM_ADF_ACCESS && (order_at(install, LEVEL_INNER)->seen & ADF_MANDATORY) != ADF_MANDATORY)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return URDOS_DER_GO;
    }
    if (event->depth == 2u) {
        return rfm_member(install, event);
    }
    if (event->depth == 3u) {
        /* Nothing inside the TAR list or the ADF access is constructed. */
        if (event->kind == URDOS_DER_ENTER) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return rfm_inner(install, event);
    }
    return URDOS_DER_GO;
}

/* Whether the profile has an ADF of this AID, made by an earlier element (clause 8.8: after "the PE containing the ADF"). */
static bool adf_made(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node node;

    for (node = urdos_fs_next_adf(fs, URDOS_NODE_NONE); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
        if (urdos_fs_df_name(fs, node, name) == aid_len && memcmp(name, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

urdos_der_verdict urdos_pkg_rfm_ends(urdos_install *install)
{
    urdos_install_sd *sd = sd_of(install);
    uint16_t seen = order_at(install, LEVEL_ELEMENT)->seen;
    uint8_t t;

    if ((seen & RFM_MANDATORY) != RFM_MANDATORY) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* After the PE of the MNO-SD, before which there is no RFM. */
    if (sd->sd_count == 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* Without securityDomainAID the instance belongs to the MNO-SD (clause 8.8). */
    sd->rfm.sd = 0u;
    if ((seen & BIT(RFM_SD_AID)) != 0u && !urdos_sd_by_aid(install->fs, sd->rfm_sd_aid, sd->rfm_sd_len, &sd->rfm.sd)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /* The ADF it names is one the profile has, made before. */
    if ((seen & BIT(RFM_ADF_ACCESS)) != 0u && !adf_made(install->fs, sd->rfm.adf_aid, sd->rfm.adf_aid_len)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /*
     * No tarList: the TAR is bytes 13 to 15 of instanceAID (clause 8.8). An AID shorter than 15 octets defines none, and
     * then "the RFM instance cannot be addressed via protocols that require TAR address": it is made with no TAR.
     */
    if ((seen & BIT(RFM_TAR_LIST)) == 0u && sd->rfm.aid_len >= 15u) {
        memcpy(sd->rfm.tars[0], &sd->rfm.aid[12], 3u);
        sd->rfm.tar_count = 1u;
    }
    /*
     * A TAR names one receiving application: one already assigned on the card (an RFM instance's, a domain's
     * TAR Value, the issuer domain's) is refused (tar_assigned, TS 102 226 v19 clause 8.2.1.3.2.7).
     */
    for (t = 0u; t < sd->rfm.tar_count; t++) {
        if (tar_assigned(install->fs, sd->rfm.tars[t], sd->sd_count)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
    }
    if (sd->rfm_count >= URDOS_RFM_MAX) {
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    }
    if (stored(install, urdos_rfm_create(install->fs, sd->rfm_count, &sd->rfm)) != URDOS_DER_GO) {
        return URDOS_DER_STOP;
    }
    sd->rfm_count++;
    return URDOS_DER_GO;
}
