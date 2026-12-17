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
 * UrdOS: a profile's security domains, key sets and RFM instances in the store
 * (core/include/urdos/sd.h). Each is an object of the file system on the MF, written octet by
 *   octet: security domain (variant: its index): AID length, AID (16), privileges (3), life
 *   cycle state; key set (variant: the domain's index times 16 plus the key version's lower
 *     four bits, 0 for the DAP key set '11', which no SCP80 version has; the kind tells
 *     SCP80's versions '01' to '0F' and '11' from SCP03's '30' to '3F', CIC v2.1 Table 4-1):
 *     counter (5), then for keys '01' to '03' their type, length, MAC length and value (32);
 *   RFM instance (variant: its index): AID length, AID (16), the domain's index, the number of
 *     TARs, the TARs (4 times 3), the MSL octet, the four access domains (length and 4 octets
 *     each: MF, MF administrative, ADF, ADF administrative), the ADF's AID length and AID (16).
 */
#include <string.h>

#include "urdos/sd.h"
#include "urdos/ecasd.h"
#include "urdos/sd_isdr.h"
#include "urdos/der_out.h"
#include "urdos/ota_counter.h"
#include "urdos/scp81.h"
#include "urdos/wipe.h"

/* A value in a row of a table: a function, so that the compiler does not judge the comparison of the row '00' to 'XX'. */
static bool in_row(unsigned value, unsigned first, unsigned last)
{
    return value >= first && value <= last;
}

urdos_key_type_use urdos_gp_key_type_use(uint8_t type)
{
#define ROW(first, last, name, use)          \
    if (in_row(type, (first), (last))) {    \
        return (use);                       \
    }
    URDOS_GP_KEY_TYPE_TABLE(ROW)
#undef ROW
    return URDOS_KEY_TYPE_REFUSED;
}

urdos_curve_use urdos_gp_curve_use(uint16_t reference)
{
#define CURVE(value, name, use)           \
    if (reference == (value)) {           \
        return (use);                     \
    }
    URDOS_GP_CURVE_TABLE(CURVE)
#undef CURVE
    return URDOS_CURVE_REFUSED;
}

urdos_access_domain_check urdos_access_domain_check_of(const uint8_t *value, uint8_t len)
{
    if (len == 0u || len > URDOS_ACCESS_DOMAIN_MAX) {
        return URDOS_ACCESS_DOMAIN_MALFORMED;
    }
#define ROW(first, last, name, data_len, taken)                                                     \
    if (in_row(value[0], (first), (last))) {                                                     \
        if (!(taken)) {                                                                            \
            return URDOS_ACCESS_DOMAIN_NOT_TAKEN;                                                  \
        }                                                                                          \
        return (len == 1u + (data_len)) ? URDOS_ACCESS_DOMAIN_TAKEN : URDOS_ACCESS_DOMAIN_MALFORMED; \
    }
    URDOS_ACCESS_DOMAIN_TABLE(ROW)
#undef ROW
    return URDOS_ACCESS_DOMAIN_NOT_TAKEN;
}

static urdos_fs_error create(urdos_fs *fs, uint8_t kind, uint8_t variant, const uint8_t *data, uint16_t size)
{
    urdos_object_info info;

    info.kind = kind;
    info.variant = variant;
    info.options = 0u;
    info.owner = urdos_fs_mf(fs);
    info.size = size;
    return urdos_fs_object_create(fs, &info, data);
}

static bool read_object(const urdos_fs *fs, uint8_t kind, uint8_t variant, uint8_t *out, uint16_t size)
{
    urdos_object object = urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
    urdos_object_info info;

    return object != URDOS_OBJECT_NONE && urdos_fs_object_info(fs, object, &info) && info.size == size
           && urdos_fs_object_read(fs, object, out, size);
}

urdos_fs_error urdos_sd_create(urdos_fs *fs, uint8_t index, const urdos_sd *sd)
{
    uint8_t raw[URDOS_SD_SIZE];
    urdos_fs_error error;

    if (index >= URDOS_SD_MAX || sd->aid_len > URDOS_SD_AID_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(raw, 0, sizeof(raw));
    if (sd->associated >= URDOS_SD_MAX || sd->msl_len > URDOS_SD_MSL_MAX || sd->tar_count > URDOS_SD_TARS) {
        return URDOS_FS_ERR_PARAMETER;
    }
    raw[0] = sd->aid_len;
    memcpy(&raw[1], sd->aid, sd->aid_len);
    memcpy(&raw[17], sd->privileges, 3u);
    raw[URDOS_SD_LIFE_CYCLE_AT] = sd->life_cycle;
    raw[21] = sd->associated;
    raw[22] = sd->msl_len;
    memcpy(&raw[23], sd->msl, sd->msl_len);
    raw[25] = sd->tar_count;
    memcpy(&raw[26], sd->tars, (size_t)sd->tar_count * 3u);
    /*
     * The object of the domain's OTA counters per TAR (urdos/ota_counter.h) is made with it, in the same
     * transaction, so that nothing made later takes its room. A domain that cannot have it is not made: both
     * entries or neither, and the counters' object taken back when the record does not go in (a slice's owner can
     * refuse the octets after the first object). Every maker's refusal for no room is URDOS_FS_ERR_FULL's own:
     * INSTALL [for install] '6A84' "Not enough memory space" (GPCS v2.4 clause 11.5.3.2, Table 11-55; core/src/
     * sd_install.c), a profile's PE-SecurityDomain not-enough-memory (TCA v3.4.1 clause 8.11; core/src/pkg_sd.c),
     * the image tool's "sd N: ..." and the factory reset's refusal (core/src/osupdate_life.c).
     */
    if (!fs->mounted) {
        return URDOS_FS_ERR_FORMAT;
    }
    if (urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD, urdos_fs_mf(fs), index) != URDOS_OBJECT_NONE) {
        return URDOS_FS_ERR_DUPLICATE_FID;
    }
    if (!urdos_sd_objects_room(fs, 2u, 0u)) {
        return URDOS_FS_ERR_FULL;
    }
    error = urdos_ota_counters_make(fs, index);
    if (error != URDOS_FS_OK) {
        return error;
    }
    error = create(fs, URDOS_OBJECT_SD, index, raw, sizeof(raw));
    if (error != URDOS_FS_OK) {
        (void)urdos_ota_counters_drop_domain(fs, index);
    }
    return error;
}

/* The record of urdos/sd.h's layout, octet by octet. */
static void sd_raw(const urdos_sd *sd, uint8_t raw[URDOS_SD_SIZE])
{
    memset(raw, 0, URDOS_SD_SIZE);
    raw[0] = sd->aid_len;
    memcpy(&raw[1], sd->aid, sd->aid_len);
    memcpy(&raw[17], sd->privileges, 3u);
    raw[URDOS_SD_LIFE_CYCLE_AT] = sd->life_cycle;
    raw[21] = sd->associated;
    raw[22] = sd->msl_len;
    memcpy(&raw[23], sd->msl, sd->msl_len);
    raw[25] = sd->tar_count;
    memcpy(&raw[26], sd->tars, (size_t)sd->tar_count * 3u);
}

/* A domain's record written whole over itself (INSTALL, core/src/sd_install.c; STORE DATA's '4F', its AID changed, CIC v2.1 clause 5.14.3). */
bool urdos_sd_write(urdos_fs *fs, uint8_t index, const urdos_sd *sd)
{
    uint8_t raw[URDOS_SD_SIZE];
    urdos_object object;
    urdos_object_info info;

    if (index >= URDOS_SD_MAX || sd->aid_len > URDOS_SD_AID_MAX || sd->associated >= URDOS_SD_MAX || sd->msl_len > URDOS_SD_MSL_MAX ||
        sd->tar_count > URDOS_SD_TARS) {
        return false;
    }
    sd_raw(sd, raw);
    object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD, urdos_fs_mf(fs), index);
    return object != URDOS_OBJECT_NONE && urdos_fs_object_info(fs, object, &info) && info.size == URDOS_SD_SIZE &&
           urdos_fs_object_write(fs, object, 0u, raw, sizeof(raw));
}

static urdos_fs_error records_remove(urdos_fs *fs, uint8_t domain);
static uint8_t part_variant(uint8_t domain, unsigned part);

urdos_fs_error urdos_sd_remove(urdos_fs *fs, uint8_t index)
{
    static const uint8_t KINDS[] = { URDOS_OBJECT_KEYSET, URDOS_OBJECT_KEYSET_SCP03 };
    urdos_object object;
    urdos_fs_error error;
    unsigned k;
    unsigned low;
    unsigned part;

    if (index >= URDOS_SD_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* Its key sets (variant: index times 16 and the version's lower four bits), its Data Store, its install parameters. */
    for (k = 0u; k < sizeof(KINDS); k++) {
        for (low = 0u; low < 16u; low++) {
            object = urdos_fs_object_find_variant(fs, KINDS[k], urdos_fs_mf(fs), (uint8_t)(((unsigned)index << 4) | low));
            if (object != URDOS_OBJECT_NONE && (error = urdos_fs_object_delete(fs, object)) != URDOS_FS_OK) {
                return error;
            }
        }
    }
    /* The domain's key records (RSA, ECC, the other versions) and every part of its Data Store go with it. */
    if ((error = records_remove(fs, index)) != URDOS_FS_OK) {
        return error;
    }
    for (part = 0u; part < URDOS_SD_STORE_PARTS(urdos_sd_store_room(index)); part++) {
        object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(fs), part_variant(index, part));
        if (object != URDOS_OBJECT_NONE && (error = urdos_fs_object_delete(fs, object)) != URDOS_FS_OK) {
            return error;
        }
    }
    object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_INSTALL, urdos_fs_mf(fs), index);
    if (object != URDOS_OBJECT_NONE && (error = urdos_fs_object_delete(fs, object)) != URDOS_FS_OK) {
        return error;
    }
    /* Its counters of the secured packets, every TAR's (urdos/ota_counter.h). */
    if ((error = urdos_ota_counters_drop_domain(fs, index)) != URDOS_FS_OK) {
        return error;
    }
    /* The record last: a cut before it leaves a domain without keys, never keys without a domain. */
    object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD, urdos_fs_mf(fs), index);
    if (object == URDOS_OBJECT_NONE) {
        return URDOS_FS_ERR_PARAMETER;
    }
    return urdos_fs_object_delete(fs, object);
}

bool urdos_sd_read(const urdos_fs *fs, uint8_t index, urdos_sd *sd)
{
    uint8_t raw[URDOS_SD_SIZE];

    if (!read_object(fs, URDOS_OBJECT_SD, index, raw, sizeof(raw)) || raw[0] > URDOS_SD_AID_MAX || raw[21] >= URDOS_SD_MAX
        || raw[22] > URDOS_SD_MSL_MAX || raw[25] > URDOS_SD_TARS) {
        return false;
    }
    sd->aid_len = raw[0];
    memcpy(sd->aid, &raw[1], URDOS_SD_AID_MAX);
    memcpy(sd->privileges, &raw[17], 3u);
    sd->life_cycle = raw[URDOS_SD_LIFE_CYCLE_AT];
    sd->associated = raw[21];
    sd->msl_len = raw[22];
    memcpy(sd->msl, &raw[23], URDOS_SD_MSL_MAX);
    sd->tar_count = raw[25];
    memcpy(sd->tars, &raw[26], sizeof(sd->tars));
    return true;
}

bool urdos_sd_by_aid(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, uint8_t *index)
{
    urdos_sd sd;
    uint8_t i;

    /*
     * The ISD-R's record holds its key sets and is never a second domain under its AID (urdos/sd_isdr.h):
     * no lookup by AID finds it. No profile holds that AID (urdos_domain_aid_reserved).
     */
    if (urdos_sd_isdr_aid(aid, aid_len)) {
        return false;
    }
    /* Row A322: nor the ECASD's, which holds the EUM key set (urdos/ecasd.h); its AID is reserved too. */
    if (urdos_ecasd_aid(aid, aid_len)) {
        return false;
    }
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (urdos_sd_read(fs, i, &sd) && sd.aid_len == aid_len && memcmp(sd.aid, aid, aid_len) == 0) {
            *index = i;
            return true;
        }
    }
    return false;
}

/* Where the key set of (domain, version) is kept; false for a version that is no key set's of this card. */
static bool keyset_place(uint8_t sd, uint8_t version, uint8_t *kind, uint8_t *variant)
{
    if (sd >= URDOS_SD_MAX || !urdos_sd_keyset_version(version)) {
        return false;
    }
    *kind = urdos_sd_scp03_version(version) ? URDOS_OBJECT_KEYSET_SCP03 : URDOS_OBJECT_KEYSET;
    *variant = (uint8_t)(((unsigned)sd << 4) | ((version == URDOS_SD_DAP_VERSION) ? 0u : (version & 0x0Fu)));
    return true;
}

bool urdos_sd_scp03_version(uint8_t version)
{
    return version >= URDOS_SD_SCP03_FIRST && version <= URDOS_SD_SCP03_LAST;
}

bool urdos_sd_keyset_version(uint8_t version)
{
    return (version >= URDOS_SD_SCP80_FIRST && version <= URDOS_SD_SCP80_LAST) || version == URDOS_SD_DAP_VERSION
           || urdos_sd_scp03_version(version);
}

/* A key's slot in a key set's record: type, length, MAC length, value (32), then its attributes (urdos/sd.h). */
static void put_attributes(uint8_t *at, const urdos_sd_key_attributes *a)
{
    at[0] = (a->usage_len <= 2u) ? a->usage_len : 0u;
    memcpy(&at[1], a->usage, 2u);
    at[3] = a->access;
    at[4] = (a->purpose_len == 2u) ? 2u : 0u;
    memcpy(&at[5], a->purpose, 2u);
    at[7] = (a->details_len <= URDOS_SD_PURPOSE_DETAILS_MAX) ? a->details_len : 0u;
    memcpy(&at[8], a->details, URDOS_SD_PURPOSE_DETAILS_MAX);
    at[8u + URDOS_SD_PURPOSE_DETAILS_MAX] = (a->access_given != 0u) ? 1u : 0u;
}

static void get_attributes(const uint8_t *at, urdos_sd_key_attributes *a)
{
    a->usage_len = (at[0] <= 2u) ? at[0] : 0u;
    memcpy(a->usage, &at[1], 2u);
    a->access = at[3];
    a->purpose_len = (at[4] == 2u) ? 2u : 0u;
    memcpy(a->purpose, &at[5], 2u);
    a->details_len = (at[7] <= URDOS_SD_PURPOSE_DETAILS_MAX) ? at[7] : 0u;
    memcpy(a->details, &at[8], URDOS_SD_PURPOSE_DETAILS_MAX);
    a->access_given = (at[8u + URDOS_SD_PURPOSE_DETAILS_MAX] != 0u) ? 1u : 0u;
}

static void put_slot(uint8_t slot[URDOS_SD_KEY_SLOT_SIZE], const urdos_sd_key *key)
{
    memset(slot, 0, URDOS_SD_KEY_SLOT_SIZE);
    slot[0] = key->type;
    slot[1] = key->len;
    slot[2] = key->mac_len;
    memcpy(&slot[3], key->data, (key->len <= URDOS_SD_KEY_MAX) ? key->len : URDOS_SD_KEY_MAX);
    put_attributes(&slot[3u + URDOS_SD_KEY_MAX], &key->attr);
}

urdos_fs_error urdos_sd_key_put(urdos_fs *fs, uint8_t sd, uint8_t version, uint8_t id, const urdos_sd_key *key, const uint8_t *counter)
{
    uint8_t raw[URDOS_SD_KEYSET_SIZE];
    uint8_t slot[URDOS_SD_KEY_SLOT_SIZE];
    uint16_t at;
    urdos_object object;
    urdos_fs_error error = URDOS_FS_OK;
    uint8_t kind;
    uint8_t variant;

    /*
     * Every key set holds AES keys: SCP03's by Amendment D v1.1.2 Table 6-1, the
     * others because the card takes no key of another type (urdos/sd.h), save the
     * triple DES keys urdos_sd_des_key_allowed names. The one place keys are stored,
     * so the installer, the image tool's provisioning and PUT KEY all meet it.
     */
    if (!keyset_place(sd, version, &kind, &variant) || id == 0u || id > URDOS_SD_KEYS ||
        (key->type != URDOS_SD_AES_TYPE && !(key->type == URDOS_SD_DES_TYPE && urdos_sd_des_key_allowed(version, id, key->data, key->len)))
        || key->len == 0u || key->len > URDOS_SD_KEY_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    at = (uint16_t)(URDOS_SD_COUNTER + (id - 1u) * URDOS_SD_KEY_SLOT_SIZE);
    put_slot(slot, key);
    object = urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
    if (object == URDOS_OBJECT_NONE) {
        memset(raw, 0, sizeof(raw));
        if (counter != NULL) {
            memcpy(raw, counter, URDOS_SD_COUNTER);
        }
        memcpy(&raw[at], slot, sizeof(slot));
        error = create(fs, kind, variant, raw, sizeof(raw));
    } else {
        uint8_t type = 0u;

        if (!urdos_fs_object_read(fs, object, raw, sizeof(raw))) {
            error = URDOS_FS_ERR_STORAGE;
        } else {
            type = raw[at];
        }
        if (error == URDOS_FS_OK && type != 0u) {
            error = URDOS_FS_ERR_DUPLICATE_FID;
        } else if (error == URDOS_FS_OK && !urdos_fs_object_write(fs, object, at, slot, sizeof(slot))) {
            error = URDOS_FS_ERR_STORAGE;
        }
    }
    urdos_wipe(raw, sizeof(raw));
    urdos_wipe(slot, sizeof(slot));
    return error;
}

bool urdos_sd_keyset_read(const urdos_fs *fs, uint8_t sd, uint8_t version, urdos_sd_keyset *set)
{
    uint8_t raw[URDOS_SD_KEYSET_SIZE];
    uint8_t i;
    uint8_t kind;
    uint8_t variant;
    bool ok = keyset_place(sd, version, &kind, &variant) && read_object(fs, kind, variant, raw, sizeof(raw));

    if (ok) {
        memcpy(set->counter, raw, URDOS_SD_COUNTER);
        for (i = 0u; i < URDOS_SD_KEYS; i++) {
            const uint8_t *slot = &raw[URDOS_SD_COUNTER + i * URDOS_SD_KEY_SLOT_SIZE];

            set->keys[i].type = slot[0];
            set->keys[i].len = (slot[1] <= URDOS_SD_KEY_MAX) ? slot[1] : 0u;
            set->keys[i].mac_len = slot[2];
            memcpy(set->keys[i].data, &slot[3], URDOS_SD_KEY_MAX);
            get_attributes(&slot[3u + URDOS_SD_KEY_MAX], &set->keys[i].attr);
        }
    }
    urdos_wipe(raw, sizeof(raw));
    return ok;
}

bool urdos_sd_counter_write(urdos_fs *fs, uint8_t sd, uint8_t version, const uint8_t counter[URDOS_SD_COUNTER])
{
    urdos_object object;
    uint8_t kind;
    uint8_t variant;

    if (!keyset_place(sd, version, &kind, &variant)) {
        return false;
    }
    object = urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
    return object != URDOS_OBJECT_NONE && urdos_fs_object_write(fs, object, 0u, counter, URDOS_SD_COUNTER);
}

static void put_domain(uint8_t *at, const urdos_access_domain *domain)
{
    at[0] = domain->len;
    memcpy(&at[1], domain->value, URDOS_ACCESS_DOMAIN_MAX);
}

static void get_domain(const uint8_t *at, urdos_access_domain *domain)
{
    domain->len = (at[0] <= URDOS_ACCESS_DOMAIN_MAX) ? at[0] : 0u;
    memcpy(domain->value, &at[1], URDOS_ACCESS_DOMAIN_MAX);
}

urdos_fs_error urdos_rfm_create(urdos_fs *fs, uint8_t index, const urdos_rfm *rfm)
{
    uint8_t raw[URDOS_RFM_SIZE];

    if (index >= URDOS_RFM_MAX || rfm->aid_len > URDOS_SD_AID_MAX || rfm->tar_count > URDOS_RFM_TARS || rfm->adf_aid_len > URDOS_SD_AID_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(raw, 0, sizeof(raw));
    raw[0] = rfm->aid_len;
    memcpy(&raw[1], rfm->aid, rfm->aid_len);
    raw[17] = rfm->sd;
    raw[18] = rfm->tar_count;
    memcpy(&raw[19], rfm->tars, 3u * rfm->tar_count);
    raw[31] = rfm->msl;
    put_domain(&raw[32], &rfm->uicc_access);
    put_domain(&raw[37], &rfm->uicc_admin);
    put_domain(&raw[42], &rfm->adf_access);
    put_domain(&raw[47], &rfm->adf_admin);
    raw[52] = rfm->adf_aid_len;
    memcpy(&raw[53], rfm->adf_aid, rfm->adf_aid_len);
    return create(fs, URDOS_OBJECT_RFM, index, raw, sizeof(raw));
}

/* An RFM instance removed (DELETE of its domain's hierarchy). */
urdos_fs_error urdos_rfm_remove(urdos_fs *fs, uint8_t index)
{
    urdos_object object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_RFM, urdos_fs_mf(fs), index);

    return (object == URDOS_OBJECT_NONE) ? URDOS_FS_ERR_PARAMETER : urdos_fs_object_delete(fs, object);
}

bool urdos_rfm_read(const urdos_fs *fs, uint8_t index, urdos_rfm *rfm)
{
    uint8_t raw[URDOS_RFM_SIZE];

    if (!read_object(fs, URDOS_OBJECT_RFM, index, raw, sizeof(raw)) || raw[0] > URDOS_SD_AID_MAX || raw[18] > URDOS_RFM_TARS
        || raw[52] > URDOS_SD_AID_MAX) {
        return false;
    }
    rfm->aid_len = raw[0];
    memcpy(rfm->aid, &raw[1], URDOS_SD_AID_MAX);
    rfm->sd = raw[17];
    rfm->tar_count = raw[18];
    memcpy(rfm->tars, &raw[19], sizeof(rfm->tars));
    rfm->msl = raw[31];
    get_domain(&raw[32], &rfm->uicc_access);
    get_domain(&raw[37], &rfm->uicc_admin);
    get_domain(&raw[42], &rfm->adf_access);
    get_domain(&raw[47], &rfm->adf_admin);
    rfm->adf_aid_len = raw[52];
    memcpy(rfm->adf_aid, &raw[53], URDOS_SD_AID_MAX);
    return true;
}

bool urdos_rfm_by_tar(const urdos_fs *fs, const uint8_t tar[3], uint8_t *index, urdos_rfm *rfm)
{
    uint8_t i;
    uint8_t t;

    for (i = 0u; i < URDOS_RFM_MAX; i++) {
        if (!urdos_rfm_read(fs, i, rfm)) {
            continue;
        }
        for (t = 0u; t < rfm->tar_count; t++) {
            if (memcmp(rfm->tars[t], tar, 3u) == 0) {
                *index = i;
                return true;
            }
        }
    }
    return false;
}

/* The one octet of the life cycle state, behind the AID and the privileges (the layout above). */
bool urdos_sd_life_cycle_write(urdos_fs *fs, uint8_t index, uint8_t life_cycle)
{
    urdos_object object;
    urdos_object_info info;

    if (index >= URDOS_SD_MAX) {
        return false;
    }
    object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD, urdos_fs_mf(fs), index);
    return object != URDOS_OBJECT_NONE && urdos_fs_object_info(fs, object, &info) && info.size == URDOS_SD_SIZE &&
           urdos_fs_object_write(fs, object, URDOS_SD_LIFE_CYCLE_AT, &life_cycle, 1u);
}

/* ---- a key set written whole, cleared, and the room for one more ---- */

bool urdos_sd_keyset_present(const urdos_fs *fs, uint8_t sd, uint8_t version)
{
    urdos_sd_keyset set;
    uint8_t i;
    bool any = false;

    if (urdos_sd_keyset_read(fs, sd, version, &set)) {
        for (i = 0u; i < URDOS_SD_KEYS; i++) {
            any = any || set.keys[i].type != 0u;
        }
    }
    urdos_wipe(&set, sizeof(set));
    return any;
}

urdos_fs_error urdos_sd_keyset_write(urdos_fs *fs, uint8_t sd, uint8_t version, const urdos_sd_keyset *set)
{
    uint8_t raw[URDOS_SD_KEYSET_SIZE];
    urdos_object object;
    urdos_fs_error error = URDOS_FS_OK;
    uint8_t kind;
    uint8_t variant;
    uint8_t i;

    if (!keyset_place(sd, version, &kind, &variant)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(raw, 0, sizeof(raw));
    memcpy(raw, set->counter, URDOS_SD_COUNTER);
    for (i = 0u; i < URDOS_SD_KEYS; i++) {
        const urdos_sd_key *key = &set->keys[i];
        uint8_t *slot = &raw[URDOS_SD_COUNTER + i * URDOS_SD_KEY_SLOT_SIZE];

        if (key->type == 0u) {
            continue;
        }
        /*
         * An SCP03 key set holds AES keys alone (Amendment D v1.1.2 Table 6-1), as
         * urdos_sd_key_put has it; a triple DES key only where urdos_sd_des_key_allowed puts one.
         */
        if (key->len == 0u || key->len > URDOS_SD_KEY_MAX || (kind == URDOS_OBJECT_KEYSET_SCP03 && key->type != URDOS_SD_AES_TYPE) ||
            (key->type == URDOS_SD_DES_TYPE && !urdos_sd_des_key_allowed(version, (uint8_t)(i + 1u), key->data, key->len))) {
            error = URDOS_FS_ERR_PARAMETER;
            break;
        }
        put_slot(slot, key);
    }
    if (error == URDOS_FS_OK) {
        object = urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
        if (object == URDOS_OBJECT_NONE) {
            error = create(fs, kind, variant, raw, sizeof(raw));
        } else if (!urdos_fs_object_write(fs, object, 0u, raw, sizeof(raw))) {
            error = URDOS_FS_ERR_STORAGE;
        }
    }
    urdos_wipe(raw, sizeof(raw));
    return error;
}

bool urdos_sd_keyset_clear(urdos_fs *fs, uint8_t sd, uint8_t version)
{
    static const uint8_t zeroes[URDOS_SD_KEYSET_SIZE];
    urdos_object object;
    uint8_t kind;
    uint8_t variant;

    if (!keyset_place(sd, version, &kind, &variant)) {
        return false;
    }
    object = urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
    /* The counters each TAR kept under this key version go with the set (urdos/ota_counter.h). */
    return object != URDOS_OBJECT_NONE && urdos_fs_object_write(fs, object, 0u, zeroes, sizeof(zeroes))
           && urdos_ota_counters_drop_version(fs, sd, version);
}

bool urdos_sd_keyset_room(const urdos_fs *fs)
{
    urdos_object_info info;
    urdos_object object;
    bool entry = fs->object_count < fs->object_capacity;

    /* An entry a deletion freed is taken again by the next creation (urdos_fs_object_create). */
    for (object = 0u; !entry && object < fs->object_count; object++) {
        entry = !urdos_fs_object_info(fs, object, &info);
    }
    return entry && urdos_fs_room(fs) >= URDOS_SD_KEYSET_SIZE;
}

/* ---- the Data Store of a domain (A109: its room from CIC v2.1 clauses 3.2.1 and 3.3.4) ---- */

/*
 * The objects a domain makes itself, which a personalisation may not write. GPCS v2.4 clause 11.11.2.3, page 222:
 * "The command shall be rejected if such data objects are presented": 'D3', '2F00', 'FF21', 'C2', 'C1'. CIC v2.1
 * clause 5.14.3, page 77: "If tag 'E0' (Key Information Template), 'C0' (Key Information), 'C1' ... or 'CF' (Key
 * Diversification Data) is present within this DGI, a response of '6A80' shall be returned" ('CF' is written by DGI
 * '00CF' alone). And those this card's GET DATA makes from its own state: 'E1' the key information, 'D5' the
 * default key version, '67' the Card Capability Information (built from the tables the checks use, A105), 'A0' and
 * 'A1' the Token Identifier Deny List of clause 11.11.5 (no Token Verification here). '85' and 'A5', the SD
 * Administration Session Parameters of SCP81 (GP Amendment B v1.2 clause 3.8, TCA v3.4.1 clause 8.6.5), are taken
 * since SCP81 is built (core/src/scp81.c), by their own rules (scp81_parameters below); nothing is "not supported".
 */
static const uint16_t STORE_REFUSED[] = { 0x00D3u, 0x2F00u, 0xFF21u, 0x00C2u, 0x00C1u, 0x00E0u, 0x00C0u, 0x00CFu,
                                          0x00E1u, 0x00D5u, 0x0067u, 0x00A0u, 0x00A1u };
/* GPCS v2.4 clause 11.1.11 and ITU-T X.690 (02/2021) clause 8.1.2.4: a tag number of 31 or more follows the first octet. */
#define TAG_MORE 0x1Fu
#define LONG_LENGTH_1 0x81u
#define ISSUER_INDEX 0u
/* GP Amendment B v1.2 Table 3-4: the set whole, and its update. */
#define SCP81_PARAMETERS 0x0085u
#define SCP81_UPDATE 0x00A5u

static bool listed(const uint16_t *list, size_t count, uint16_t tag)
{
    for (size_t i = 0u; i < count; i++) {
        if (list[i] == tag) {
            return true;
        }
    }
    return false;
}

uint16_t urdos_sd_store_room(uint8_t domain)
{
    return (domain == ISSUER_INDEX) ? (uint16_t)URDOS_SD_STORE_ROOM_ISD : (uint16_t)URDOS_SD_STORE_ROOM_SSD;
}

/* Where things are in the record of a store of `room` octets. */
#define AT_COUNT 0u
#define AT_DEFAULT 1u
#define AT_USED 2u
#define AT_PRESENT URDOS_SD_STORE_HEAD
#define AT_AREA(room) (URDOS_SD_STORE_HEAD + URDOS_SD_STORE_OBJECTS(room))

/* The octets of a tag as GET DATA's P1 and P2 name it: one for '00 xx', two for any other. */
static size_t tag_octets(uint16_t tag)
{
    return (tag <= 0xFFu) ? 1u : 2u;
}

static size_t length_octets(size_t len)
{
    return (len < 0x80u) ? 1u : 2u;
}

/*
 * One object of the area at `at`: its tag, its recorded maximum and where its value begins; false for octets that are
 * no object (a tag of more than two octets, a length that is neither one octet nor '81 xx', a value past `end`).
 */
static bool object_at(const uint8_t *raw, size_t at, size_t end, uint16_t *tag, size_t *max, size_t *value)
{
    size_t n = at;

    if (n >= end) {
        return false;
    }
    if ((raw[n] & TAG_MORE) == TAG_MORE) {
        if (n + 1u >= end || (raw[n + 1u] & 0x80u) != 0u) {
            return false;
        }
        *tag = (uint16_t)((raw[n] << 8) | raw[n + 1u]);
        n += 2u;
    } else {
        *tag = raw[n];
        n += 1u;
    }
    if (n >= end) {
        return false;
    }
    if (raw[n] < 0x80u) {
        *max = raw[n];
        n += 1u;
    } else if (raw[n] == LONG_LENGTH_1 && n + 1u < end && raw[n + 1u] >= 0x80u) {
        *max = raw[n + 1u];
        n += 2u;
    } else {
        return false;
    }
    if (*max > end - n) {
        return false;
    }
    *value = n;
    return true;
}

/* The store's record is one: its count, its used room and every object within them, each present length within its maximum. */
static bool store_sound(const urdos_sd_store *store)
{
    const uint8_t *raw = store->raw;
    size_t used = ((size_t)raw[AT_USED] << 8) | raw[AT_USED + 1u];
    size_t area = AT_AREA(store->room);
    size_t at = area;
    unsigned i;

    if (raw[AT_COUNT] > URDOS_SD_STORE_OBJECTS(store->room) || used > store->room) {
        return false;
    }
    for (i = 0u; i < raw[AT_COUNT]; i++) {
        uint16_t tag;
        size_t max;
        size_t value;

        if (!object_at(raw, at, area + used, &tag, &max, &value) || raw[AT_PRESENT + i] > max) {
            return false;
        }
        at = value + max;
    }
    return at == area + used;
}

/* Part p of a store: its variant and its size within the record. */
static uint8_t part_variant(uint8_t domain, unsigned part)
{
    return (uint8_t)((part << 4) | (domain & 0x0Fu));
}

static uint16_t part_size(uint16_t room, unsigned part)
{
    size_t total = URDOS_SD_STORE_SIZE(room);
    size_t from = (size_t)part * URDOS_SD_STORE_PART;

    return (uint16_t)((total - from < URDOS_SD_STORE_PART) ? total - from : URDOS_SD_STORE_PART);
}

bool urdos_sd_store_load(const urdos_fs *fs, uint8_t domain, urdos_sd_store *store)
{
    unsigned part;
    unsigned parts;

    memset(store, 0, sizeof(*store));
    if (domain >= URDOS_SD_MAX) {
        return false;
    }
    store->domain = domain;
    store->room = urdos_sd_store_room(domain);
    parts = URDOS_SD_STORE_PARTS(store->room);
    /* No first part: a domain whose store was never written, empty. */
    if (urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(fs), part_variant(domain, 0u)) == URDOS_OBJECT_NONE) {
        return true;
    }
    for (part = 0u; part < parts; part++) {
        if (!read_object(fs, URDOS_OBJECT_SD_STORE, part_variant(domain, part), &store->raw[part * URDOS_SD_STORE_PART],
                         part_size(store->room, part))) {
            return false;
        }
    }
    return store_sound(store);
}

urdos_sd_store_result urdos_sd_store_save(urdos_fs *fs, const urdos_sd_store *store)
{
    unsigned part;
    unsigned parts = URDOS_SD_STORE_PARTS(store->room);
    unsigned missing = 0u;

    if (!store->changed) {
        return URDOS_SD_STORE_OK;
    }
    /* The room for the parts not there yet, asked before the first is made: a store is all its parts or none. */
    for (part = 0u; part < parts; part++) {
        if (urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(fs), part_variant(store->domain, part)) == URDOS_OBJECT_NONE) {
            missing++;
        }
    }
    if (missing != 0u && !urdos_sd_objects_room(fs, (uint8_t)missing, URDOS_SD_STORE_SIZE(store->room))) {
        return URDOS_SD_STORE_FULL;
    }
    for (part = 0u; part < parts; part++) {
        uint8_t variant = part_variant(store->domain, part);
        const uint8_t *data = &store->raw[part * URDOS_SD_STORE_PART];
        uint16_t size = part_size(store->room, part);
        urdos_object object = urdos_fs_object_find_variant(fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(fs), variant);
        urdos_fs_error error;

        if (object != URDOS_OBJECT_NONE) {
            if (!urdos_fs_object_write(fs, object, 0u, data, size)) {
                return URDOS_SD_STORE_STORAGE;
            }
            continue;
        }
        error = create(fs, URDOS_OBJECT_SD_STORE, variant, data, size);
        if (error != URDOS_FS_OK) {
            return (error == URDOS_FS_ERR_FULL) ? URDOS_SD_STORE_FULL : URDOS_SD_STORE_STORAGE;
        }
    }
    return URDOS_SD_STORE_OK;
}

/* The object of a tag: its index among the objects, its value's place and maximum; false for none. */
static bool store_find(const urdos_sd_store *store, uint16_t tag, unsigned *index, size_t *value, size_t *max)
{
    const uint8_t *raw = store->raw;
    size_t area = AT_AREA(store->room);
    size_t used = ((size_t)raw[AT_USED] << 8) | raw[AT_USED + 1u];
    size_t at = area;
    unsigned i;

    for (i = 0u; i < raw[AT_COUNT]; i++) {
        uint16_t here;

        if (!object_at(raw, at, area + used, &here, max, value)) {
            return false;
        }
        if (here == tag) {
            *index = i;
            return true;
        }
        at = *value + *max;
    }
    return false;
}

/*
 * One object put with `reserve` octets recorded as its maximum when it is new (at least
 * its length): put_own's with the maximum its value; the Token Identifier Deny List
 * reserves room to grow, since a recorded maximum is never raised (CIC v2.1 page 78).
 */
static urdos_sd_store_result put_reserved(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len, size_t reserve);

urdos_sd_store_result urdos_sd_store_put_own(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len)
{
    return put_reserved(store, tag, value, len, len);
}

urdos_sd_store_result urdos_sd_store_put_room(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len, size_t reserve)
{
    return put_reserved(store, tag, value, len, (reserve > len) ? reserve : len);
}

bool urdos_sd_store_value(const urdos_sd_store *store, uint16_t tag, uint8_t *out, size_t max, size_t *len)
{
    unsigned index = 0u;
    size_t at = 0u;
    size_t room = 0u;

    if (!store_find(store, tag, &index, &at, &room) || store->raw[AT_PRESENT + index] > max) {
        return false;
    }
    memcpy(out, &store->raw[at], store->raw[AT_PRESENT + index]);
    *len = store->raw[AT_PRESENT + index];
    return true;
}

static urdos_sd_store_result put_reserved(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len, size_t reserve)
{
    uint8_t *raw = store->raw;
    size_t area = AT_AREA(store->room);
    size_t used = ((size_t)raw[AT_USED] << 8) | raw[AT_USED + 1u];
    unsigned index = 0u;
    size_t at = 0u;
    size_t max = 0u;
    size_t whole;

    /* A tag of more than two octets, or a two-octet one whose first octet is no first octet of one (X.690 clause 8.1.2.4). */
    if (tag > 0xFFu && (((tag >> 8) & TAG_MORE) != TAG_MORE || (tag & 0x80u) != 0u)) {
        return URDOS_SD_STORE_NOT_SUPPORTED;
    }
    if (tag <= 0xFFu && (tag & TAG_MORE) == TAG_MORE) {
        return URDOS_SD_STORE_MALFORMED;
    }
    if (store_find(store, tag, &index, &at, &max)) {
        /* CIC v2.1 page 78: "If the new length is greater than the previously recorded maximum length ... '6A80'". */
        if (len > max) {
            return URDOS_SD_STORE_TOO_LONG;
        }
        memset(&raw[at], 0, max);
        memcpy(&raw[at], value, len);
        raw[AT_PRESENT + index] = (uint8_t)len;
        store->changed = true;
        return URDOS_SD_STORE_OK;
    }
    /* "If there is not enough memory space left in the Data Store to write the data object, a response of '6A84'". */
    whole = tag_octets(tag) + length_octets(reserve) + reserve;
    if (reserve > URDOS_SD_STORE_VALUE_MAX || whole > store->room - used || raw[AT_COUNT] >= URDOS_SD_STORE_OBJECTS(store->room)) {
        return URDOS_SD_STORE_FULL;
    }
    at = area + used;
    if (tag > 0xFFu) {
        raw[at++] = (uint8_t)(tag >> 8);
    }
    raw[at++] = (uint8_t)tag;
    if (reserve >= 0x80u) {
        raw[at++] = LONG_LENGTH_1;
    }
    raw[at++] = (uint8_t)reserve;
    memset(&raw[at], 0, reserve);
    memcpy(&raw[at], value, len);
    raw[AT_PRESENT + raw[AT_COUNT]] = (uint8_t)len;
    raw[AT_COUNT] = (uint8_t)(raw[AT_COUNT] + 1u);
    used += whole;
    raw[AT_USED] = (uint8_t)(used >> 8);
    raw[AT_USED + 1u] = (uint8_t)used;
    store->changed = true;
    return URDOS_SD_STORE_OK;
}

/* An object taken out and the objects after it moved up (the '85' a null length removes, or one that grows). */
static void store_drop(urdos_sd_store *store, uint16_t tag)
{
    uint8_t *raw = store->raw;
    size_t area = AT_AREA(store->room);
    size_t used = ((size_t)raw[AT_USED] << 8) | raw[AT_USED + 1u];
    size_t at = area;
    unsigned i;

    for (i = 0u; i < raw[AT_COUNT]; i++) {
        uint16_t here = 0u;
        size_t max = 0u;
        size_t value = 0u;

        if (!object_at(raw, at, area + used, &here, &max, &value)) {
            return;
        }
        if (here == tag) {
            size_t end = value + max;
            size_t whole = end - at;
            unsigned j;

            memmove(&raw[at], &raw[end], area + used - end);
            memset(&raw[area + used - whole], 0, whole);
            for (j = i; j + 1u < raw[AT_COUNT]; j++) {
                raw[AT_PRESENT + j] = raw[AT_PRESENT + j + 1u];
            }
            raw[AT_PRESENT + raw[AT_COUNT] - 1u] = 0u;
            raw[AT_COUNT] = (uint8_t)(raw[AT_COUNT] - 1u);
            used -= whole;
            raw[AT_USED] = (uint8_t)(used >> 8);
            raw[AT_USED + 1u] = (uint8_t)used;
            store->changed = true;
            return;
        }
        at = value + max;
    }
}

/*
 * The SD Administration Session Parameters, GP Amendment B v1.2 clause 3.8 (page 30): "tag '85' ... shall be
 * used to create or update the complete set ... Parameters may be removed all at once using tag '85' with a null
 * length"; 'A5' creates, updates or removes sub-TLVs (urdos_scp81_update_stored: "length set to 0" removes one);
 * "tags '85' ... and 'A5' ... are mutually exclusive", every value held to Table 3-4 by urdos_scp81_check_stored
 * ('6A80' for one that is not). Kept as the object '85', replaced whole (a recorded maximum does not bind it:
 * the set is the clause's, not a Data Store object of CIC v2.1 page 78), so it may grow to what the room holds:
 * the 172 octets of TCA test specification v3.4 PE-SecurityDomain-MNO-SD-5 in the ISD's 256. "Spanning across
 * (at least) two consecutive STORE DATA commands" is core/src/sd_perso.c's object in parts.
 */
static urdos_sd_store_result scp81_parameters(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len)
{
    uint8_t merged[URDOS_SD_STORE_VALUE_MAX];
    uint8_t stored[URDOS_SD_STORE_VALUE_MAX];
    size_t stored_len = 0u;
    uint16_t merged_len = 0u;
    urdos_sd_store_result result;

    if (len > URDOS_SD_STORE_VALUE_MAX) {
        return URDOS_SD_STORE_FULL;
    }
    if (tag == SCP81_PARAMETERS && len == 0u) {
        store_drop(store, SCP81_PARAMETERS);
        return URDOS_SD_STORE_OK;
    }
    if (urdos_scp81_check_stored((uint8_t)tag, value, (uint16_t)len) != URDOS_SCP81_TAKEN) {
        return URDOS_SD_STORE_MALFORMED;
    }
    if (tag == SCP81_PARAMETERS) {
        memcpy(merged, value, len);
        merged_len = (uint16_t)len;
    } else {
        if (!urdos_sd_store_value(store, SCP81_PARAMETERS, stored, sizeof(stored), &stored_len)) {
            stored_len = 0u;
        }
        /* The set as the update leaves it, held whole again (an update may bring '85' where 'A5' was kept). */
        if (!urdos_scp81_update_stored(stored, (uint16_t)stored_len, value, (uint16_t)len, merged, (uint16_t)sizeof(merged), &merged_len) ||
            (merged_len != 0u && urdos_scp81_check_stored((uint8_t)SCP81_PARAMETERS, merged, merged_len) != URDOS_SCP81_TAKEN)) {
            urdos_wipe(stored, sizeof(stored));
            urdos_wipe(merged, sizeof(merged));
            return URDOS_SD_STORE_MALFORMED;
        }
    }
    store_drop(store, SCP81_PARAMETERS);
    result = (merged_len == 0u) ? URDOS_SD_STORE_OK : put_reserved(store, SCP81_PARAMETERS, merged, merged_len, merged_len);
    urdos_wipe(stored, sizeof(stored));
    urdos_wipe(merged, sizeof(merged));
    return result;
}

urdos_sd_store_result urdos_sd_store_put(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len)
{
    if (listed(STORE_REFUSED, sizeof(STORE_REFUSED) / sizeof(STORE_REFUSED[0]), tag)) {
        return URDOS_SD_STORE_REFUSED;
    }
    if (tag == SCP81_PARAMETERS || tag == SCP81_UPDATE) {
        return scp81_parameters(store, tag, value, len);
    }
    if (tag == URDOS_RAS_POLL_TAG) {
        /* The RAS Polling Parameters, held to urdos/ras_poll.h's table ('6A 80' for one that is not). */
        if (len != 0u && (len > 0xFFFFu || urdos_ras_poll_check(value, (uint16_t)len) != URDOS_RAS_POLL_OK)) {
            return URDOS_SD_STORE_MALFORMED;
        }
        store_drop(store, tag);
        return (len == 0u) ? URDOS_SD_STORE_OK : put_reserved(store, tag, value, len, len);
    }
    return urdos_sd_store_put_own(store, tag, value, len);
}

/* The tag of a walked item as GET DATA's P1 and P2 name it: one octet after '00', or two; false for a longer one. */
static bool item_tag(const urdos_der_item *item, uint16_t *tag)
{
    size_t length_octets_of = (item->length < 0x80u) ? 1u : (item->length < 0x100u) ? 2u : 3u;
    size_t tag_octets_of = item->whole_length - item->length - length_octets_of;

    if (tag_octets_of == 1u) {
        *tag = item->whole[0];
        return true;
    }
    if (tag_octets_of == 2u) {
        *tag = (uint16_t)((item->whole[0] << 8) | item->whole[1]);
        return true;
    }
    return false;
}

/*
 * '4F' is the ISD's AID to change ("the value of this tag is not written in the Data Store but becomes the AID of the
 * Issuer Security Domain", CIC v2.1 page 77) and is the caller's (core/src/sd_perso.c); a supplementary domain's "may
 * be rejected or may be written": refused here, as no GET DATA of an SSD names it.
 */
#define TAG_AID 0x004Fu

urdos_sd_store_result urdos_sd_store_put_tlvs(urdos_sd_store *store, const uint8_t *data, size_t len, bool issuer)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status status;
    uint16_t tag;

    /* An empty run writes nothing: no clause refuses it (a DGI '0070' of no objects). */
    while ((status = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        urdos_sd_store_result result;

        if (!item_tag(&item, &tag)) {
            return URDOS_SD_STORE_NOT_SUPPORTED;
        }
        if (tag == TAG_AID) {
            if (issuer) {
                continue;
            }
            return URDOS_SD_STORE_REFUSED;
        }
        result = urdos_sd_store_put(store, tag, item.value, item.length);
        if (result != URDOS_SD_STORE_OK) {
            return result;
        }
    }
    return (status == URDOS_DER_IN_END) ? URDOS_SD_STORE_OK : URDOS_SD_STORE_MALFORMED;
}

uint8_t urdos_sd_store_default_kvn(const urdos_sd_store *store)
{
    return store->raw[AT_DEFAULT];
}

void urdos_sd_store_set_default_kvn(urdos_sd_store *store, uint8_t kvn)
{
    store->raw[AT_DEFAULT] = kvn;
    store->changed = true;
}

urdos_sd_store_result urdos_sd_store_tlvs(urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len)
{
    urdos_sd_store store;
    urdos_sd_store_result result;

    if (!urdos_sd_store_load(fs, domain, &store)) {
        return URDOS_SD_STORE_STORAGE;
    }
    result = urdos_sd_store_put_tlvs(&store, data, len, false);
    if (result == URDOS_SD_STORE_TOO_LONG) {
        return URDOS_SD_STORE_FULL;
    }
    return (result == URDOS_SD_STORE_OK) ? urdos_sd_store_save(fs, &store) : result;
}

bool urdos_sd_store_get(const urdos_fs *fs, uint8_t domain, uint16_t tag, uint8_t *out, size_t max, size_t *len)
{
    urdos_sd_store store;
    unsigned index = 0u;
    size_t at = 0u;
    size_t room = 0u;
    bool ok = urdos_sd_store_load(fs, domain, &store) && store_find(&store, tag, &index, &at, &room)
              && store.raw[AT_PRESENT + index] <= max;

    if (ok) {
        memcpy(out, &store.raw[at], store.raw[AT_PRESENT + index]);
        *len = store.raw[AT_PRESENT + index];
    }
    return ok;
}

uint8_t urdos_sd_default_kvn(const urdos_fs *fs, uint8_t domain)
{
    urdos_sd_store store;

    return urdos_sd_store_load(fs, domain, &store) ? urdos_sd_store_default_kvn(&store) : 0u;
}

/* ---- the keys that are no key set's (urdos/sd.h) ---- */

#define HEAD_DOMAIN 0u
#define HEAD_VERSION 1u
#define HEAD_ID 2u
#define HEAD_PLACE 3u
#define HEAD_PLACES 4u
#define HEAD_SIZE 5u
#define CHUNK (URDOS_OBJECT_SIZE_MAX - HEAD_SIZE)
/* A record as its objects hold it: attributes, count, per component type and length (2), the values' length (2), the values. */
#define SERIAL_MAX (URDOS_SD_ATTRIBUTES_SIZE + 1u + 3u * URDOS_SD_COMPONENTS_MAX + 2u + URDOS_SD_VALUES_MAX)
#define PLACES_MAX ((SERIAL_MAX + CHUNK - 1u) / CHUNK)

bool urdos_sd_record_version(uint8_t version)
{
    /* A102: and SCP11's '18' to '1F' (CIC v2.1 Table 4-1; GP Amendment F v1.2 clause 5.1's keys). */
    /* And SCP81's '40' to '4F', the PSK TLS key and its DEK (GP Amendment B v1.2 clause 3.3.2). */
    return (version >= URDOS_SD_RECORD_FIRST && version <= URDOS_SD_RECORD_LAST && version != URDOS_SD_RECORD_CASD) ||
           (version >= URDOS_SD_SCP11_FIRST && version <= URDOS_SD_SCP11_LAST) ||
           (version >= URDOS_SD_SCP81_FIRST && version <= URDOS_SD_SCP81_LAST);
}

bool urdos_sd_objects_room(const urdos_fs *fs, uint8_t entries, uint32_t octets)
{
    urdos_object_info info;
    urdos_object object;
    uint32_t free_entries = (fs->object_count < fs->object_capacity) ? (uint32_t)(fs->object_capacity - fs->object_count) : 0u;

    /* An entry a deletion freed is taken again by the next creation (urdos_fs_object_create). */
    for (object = 0u; object < fs->object_count; object++) {
        if (!urdos_fs_object_info(fs, object, &info)) {
            free_entries++;
        }
    }
    return free_entries >= entries && urdos_fs_room(fs) >= octets;
}

static size_t serialise(const urdos_sd_record *r, uint8_t *out)
{
    size_t n = 0u;
    uint8_t i;

    put_attributes(out, &r->attr);
    n = URDOS_SD_ATTRIBUTES_SIZE;
    out[n++] = r->count;
    for (i = 0u; i < r->count; i++) {
        out[n++] = r->c[i].type;
        out[n++] = (uint8_t)(r->c[i].len >> 8);
        out[n++] = (uint8_t)r->c[i].len;
    }
    out[n++] = (uint8_t)(r->values_len >> 8);
    out[n++] = (uint8_t)r->values_len;
    memcpy(&out[n], r->values, r->values_len);
    return n + r->values_len;
}

static bool deserialise(const uint8_t *in, size_t len, urdos_sd_record *r)
{
    size_t n = URDOS_SD_ATTRIBUTES_SIZE;
    uint16_t at = 0u;
    uint8_t i;

    if (len < n + 3u) {
        return false;
    }
    get_attributes(in, &r->attr);
    r->count = in[n++];
    if (r->count == 0u || r->count > URDOS_SD_COMPONENTS_MAX || len < n + 3u * r->count + 2u) {
        return false;
    }
    for (i = 0u; i < r->count; i++) {
        r->c[i].type = in[n];
        r->c[i].len = (uint16_t)((in[n + 1u] << 8) | in[n + 2u]);
        r->c[i].at = at;
        if (r->c[i].len > URDOS_SD_VALUES_MAX - at) {
            return false;
        }
        at = (uint16_t)(at + r->c[i].len);
        n += 3u;
    }
    r->values_len = (uint16_t)((in[n] << 8) | in[n + 1u]);
    n += 2u;
    if (r->values_len != at || len != n + r->values_len) {
        return false;
    }
    memcpy(r->values, &in[n], r->values_len);
    return true;
}

/* The objects of a record by place: false when one is missing, or the record has none. */
static bool record_objects(const urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, urdos_object objects[PLACES_MAX],
                           uint8_t *places)
{
    urdos_object_info info;
    urdos_object object;
    uint8_t head[HEAD_SIZE];
    uint8_t found = 0u;

    *places = 0u;
    for (object = 0u; object < fs->object_count; object++) {
        if (!urdos_fs_object_info(fs, object, &info) || info.kind != URDOS_OBJECT_SD_KEY || info.owner != urdos_fs_mf(fs)
            || !urdos_fs_object_read(fs, object, head, HEAD_SIZE)) {
            continue;
        }
        if (head[HEAD_DOMAIN] != domain || head[HEAD_VERSION] != version || head[HEAD_ID] != id || head[HEAD_PLACES] == 0u
            || head[HEAD_PLACES] > PLACES_MAX || head[HEAD_PLACE] >= head[HEAD_PLACES]) {
            continue;
        }
        if (*places != 0u && *places != head[HEAD_PLACES]) {
            return false;
        }
        *places = head[HEAD_PLACES];
        objects[head[HEAD_PLACE]] = object;
        found = (uint8_t)(found | (1u << head[HEAD_PLACE]));
    }
    return *places != 0u && found == (uint8_t)((1u << *places) - 1u);
}

bool urdos_sd_record_read(const urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, urdos_sd_record *record)
{
    static const urdos_object none[PLACES_MAX] = { 0 };
    urdos_object objects[PLACES_MAX];
    uint8_t serial[SERIAL_MAX];
    uint8_t chunk[URDOS_OBJECT_SIZE_MAX];
    urdos_object_info info;
    size_t len = 0u;
    uint8_t places = 0u;
    uint8_t p;
    bool ok;

    memcpy(objects, none, sizeof(objects));
    memset(record, 0, sizeof(*record));
    ok = domain < URDOS_SD_MAX && record_objects(fs, domain, version, id, objects, &places);
    for (p = 0u; ok && p < places; p++) {
        ok = urdos_fs_object_info(fs, objects[p], &info) && info.size > HEAD_SIZE && info.size - HEAD_SIZE <= sizeof(serial) - len
             && urdos_fs_object_read(fs, objects[p], chunk, info.size);
        if (ok) {
            memcpy(&serial[len], &chunk[HEAD_SIZE], info.size - HEAD_SIZE);
            len += info.size - HEAD_SIZE;
        }
    }
    ok = ok && deserialise(serial, len, record);
    if (ok) {
        record->version = version;
        record->id = id;
    }
    urdos_wipe(serial, sizeof(serial));
    urdos_wipe(chunk, sizeof(chunk));
    return ok;
}

/* The lowest variant no record object has. */
static bool free_variant(const urdos_fs *fs, uint8_t *variant)
{
    uint8_t taken[32];
    urdos_object_info info;
    urdos_object object;
    unsigned v;

    memset(taken, 0, sizeof(taken));
    for (object = 0u; object < fs->object_count; object++) {
        if (urdos_fs_object_info(fs, object, &info) && info.kind == URDOS_OBJECT_SD_KEY) {
            taken[info.variant >> 3] = (uint8_t)(taken[info.variant >> 3] | (1u << (info.variant & 7u)));
        }
    }
    for (v = 0u; v < 256u; v++) {
        if ((taken[v >> 3] & (1u << (v & 7u))) == 0u) {
            *variant = (uint8_t)v;
            return true;
        }
    }
    return false;
}

/* A102: an SK.SD.ECKA (KID '11', '13', '15' of an SCP11 version), whose certificate store is (version, KID + '80'). */
#define SCP11_STORE_FLAG 0x80u
#define SCP11_WHITELIST_FLAG 0xC0u
static urdos_fs_error records_remove_matching(urdos_fs *fs, uint8_t domain, bool one, uint8_t version, uint8_t id);
static bool scp11_private(uint8_t version, uint8_t id)
{
    /*
     * And PK.CA-KLOC.ECDSA (KID '10', '20' to '2F'), whose CA-KLOC Identifier (KID +
     * '80') goes when it is "deleted or replaced" (GP Amendment F v1.2 clause 6.9).
     */
    return version >= URDOS_SD_SCP11_FIRST && version <= URDOS_SD_SCP11_LAST &&
           (id == 0x11u || id == 0x13u || id == 0x15u || id == 0x10u || (id >= 0x20u && id <= 0x2Fu));
}

urdos_fs_error urdos_sd_record_write(urdos_fs *fs, uint8_t domain, const urdos_sd_record *record)
{
    static const urdos_object none[PLACES_MAX] = { 0 };
    urdos_object objects[PLACES_MAX];
    uint8_t serial[SERIAL_MAX];
    uint8_t chunk[URDOS_OBJECT_SIZE_MAX];
    uint8_t places = 0u;
    uint8_t wanted;
    uint8_t p;
    size_t len;
    urdos_fs_error error = URDOS_FS_OK;
    bool there;

    if (domain >= URDOS_SD_MAX || record->count == 0u || record->count > URDOS_SD_COMPONENTS_MAX || record->values_len > URDOS_SD_VALUES_MAX) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* A102: GP Amendment F v1.2 clause 6.7, "When the SK.SD.ECKA is deleted or replaced, the SCP11 certificate store shall be automatically deleted by the SD". */
    if (scp11_private(record->version, record->id)) {
        (void)records_remove_matching(fs, domain, true, record->version, (uint8_t)(record->id | SCP11_STORE_FLAG));
    }
    memcpy(objects, none, sizeof(objects));
    len = serialise(record, serial);
    wanted = (uint8_t)((len + CHUNK - 1u) / CHUNK);
    there = record_objects(fs, domain, record->version, record->id, objects, &places);
    if (there) {
        urdos_object_info info;
        size_t had = 0u;

        for (p = 0u; p < places; p++) {
            had += urdos_fs_object_info(fs, objects[p], &info) ? (size_t)(info.size - HEAD_SIZE) : 0u;
        }
        if (places != wanted || had != len) {
            error = URDOS_FS_ERR_PARAMETER;
        }
    } else if (!urdos_sd_objects_room(fs, wanted, (uint32_t)(len + (size_t)wanted * HEAD_SIZE))) {
        error = URDOS_FS_ERR_FULL;
    }
    for (p = 0u; error == URDOS_FS_OK && p < wanted; p++) {
        size_t from = (size_t)p * CHUNK;
        size_t n = (len - from < CHUNK) ? len - from : CHUNK;

        chunk[HEAD_DOMAIN] = domain;
        chunk[HEAD_VERSION] = record->version;
        chunk[HEAD_ID] = record->id;
        chunk[HEAD_PLACE] = p;
        chunk[HEAD_PLACES] = wanted;
        memcpy(&chunk[HEAD_SIZE], &serial[from], n);
        if (there) {
            if (!urdos_fs_object_write(fs, objects[p], 0u, chunk, (uint16_t)(HEAD_SIZE + n))) {
                error = URDOS_FS_ERR_STORAGE;
            }
        } else {
            uint8_t variant = 0u;

            error = free_variant(fs, &variant) ? create(fs, URDOS_OBJECT_SD_KEY, variant, chunk, (uint16_t)(HEAD_SIZE + n)) : URDOS_FS_ERR_FULL;
        }
    }
    urdos_wipe(serial, sizeof(serial));
    urdos_wipe(chunk, sizeof(chunk));
    return error;
}

bool urdos_sd_record_move(urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, uint8_t new_version)
{
    urdos_object objects[PLACES_MAX];
    uint8_t places = 0u;
    uint8_t p;
    bool ok = record_objects(fs, domain, version, id, objects, &places);

    for (p = 0u; ok && p < places; p++) {
        ok = urdos_fs_object_write(fs, objects[p], HEAD_VERSION, &new_version, 1u);
    }
    return ok;
}

/* Every first object of a domain's records, given to `each` with its version and identifier. */
static bool record_heads_next(const urdos_fs *fs, uint8_t domain, uint8_t min_version, uint8_t min_id, bool any_id, uint8_t *version, uint8_t *id)
{
    urdos_object_info info;
    urdos_object object;
    uint8_t head[HEAD_SIZE];
    unsigned best = 0x10000u;
    unsigned after = ((unsigned)min_version << 8) | min_id;

    for (object = 0u; object < fs->object_count; object++) {
        unsigned key;

        if (!urdos_fs_object_info(fs, object, &info) || info.kind != URDOS_OBJECT_SD_KEY || !urdos_fs_object_read(fs, object, head, HEAD_SIZE)
            || head[HEAD_DOMAIN] != domain || head[HEAD_PLACE] != 0u) {
            continue;
        }
        key = ((unsigned)head[HEAD_VERSION] << 8) | head[HEAD_ID];
        if ((any_id && head[HEAD_VERSION] == min_version) || (!any_id && key > after && key < best)) {
            best = key;
            if (any_id) {
                break;
            }
        }
    }
    if (best == 0x10000u) {
        return false;
    }
    *version = (uint8_t)(best >> 8);
    *id = (uint8_t)best;
    return true;
}

bool urdos_sd_record_any(const urdos_fs *fs, uint8_t domain, uint8_t version)
{
    uint8_t v = 0u;
    uint8_t i = 0u;

    return record_heads_next(fs, domain, version, 0u, true, &v, &i);
}

bool urdos_sd_record_next(const urdos_fs *fs, uint8_t domain, uint8_t *version, uint8_t *id)
{
    return record_heads_next(fs, domain, *version, *id, false, version, id);
}

/*
 * Every object of a domain's key records, or of one record (version and identifier), removed: DELETE [key] of a key
 * that is no key set's and DELETE of the domain (core/src/sd_delete.c). URDOS_FS_ERR_PARAMETER when there was none.
 */
static urdos_fs_error records_remove_matching(urdos_fs *fs, uint8_t domain, bool one, uint8_t version, uint8_t id)
{
    urdos_object_info info;
    urdos_object object;
    uint8_t head[HEAD_SIZE];
    bool found = false;

    for (object = 0u; object < fs->object_count; object++) {
        urdos_fs_error error;

        if (!urdos_fs_object_info(fs, object, &info) || info.kind != URDOS_OBJECT_SD_KEY || info.owner != urdos_fs_mf(fs) ||
            !urdos_fs_object_read(fs, object, head, HEAD_SIZE) || head[HEAD_DOMAIN] != domain ||
            (one && (head[HEAD_VERSION] != version || head[HEAD_ID] != id))) {
            continue;
        }
        if ((error = urdos_fs_object_delete(fs, object)) != URDOS_FS_OK) {
            return error;
        }
        found = true;
    }
    return found ? URDOS_FS_OK : URDOS_FS_ERR_PARAMETER;
}

static urdos_fs_error records_remove(urdos_fs *fs, uint8_t domain)
{
    urdos_fs_error error = records_remove_matching(fs, domain, false, 0u, 0u);

    return (error == URDOS_FS_ERR_PARAMETER) ? URDOS_FS_OK : error;
}

urdos_fs_error urdos_sd_record_delete(urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id)
{
    /* A102: the certificate store goes with its SK.SD.ECKA (GP Amendment F v1.2 clause 6.7). */
    if (domain < URDOS_SD_MAX && scp11_private(version, id)) {
        (void)records_remove_matching(fs, domain, true, version, (uint8_t)(id | SCP11_STORE_FLAG));
        /* Clause 6.8, "When a PK.CA-KLOC.ECDSA is deleted, a whitelist linked to it shall also be deleted". */
        if (id == 0x10u || (id >= 0x20u && id <= 0x2Fu)) {
            (void)records_remove_matching(fs, domain, true, version, (uint8_t)(id | SCP11_WHITELIST_FLAG));
        }
    }
    return (domain >= URDOS_SD_MAX) ? URDOS_FS_ERR_PARAMETER : records_remove_matching(fs, domain, true, version, id);
}

uint8_t urdos_sd_record_places(uint16_t values_len)
{
    size_t len = URDOS_SD_ATTRIBUTES_SIZE + 1u + 3u * URDOS_SD_COMPONENTS_MAX + 2u + values_len;

    return (uint8_t)((len + CHUNK - 1u) / CHUNK);
}

bool urdos_sd_record_room(const urdos_fs *fs, uint16_t values_len)
{
    size_t len = URDOS_SD_ATTRIBUTES_SIZE + 1u + 3u * URDOS_SD_COMPONENTS_MAX + 2u + values_len;
    uint8_t places = urdos_sd_record_places(values_len);

    return urdos_sd_objects_room(fs, places, (uint32_t)(len + (size_t)places * HEAD_SIZE));
}

/*
 * CIC v2.1 clause 5.14.4.1 (page 79): "'00' shall always be accepted ... '01' shall only be accepted if the SD holding
 * the key set is the selected or the targeted application ... '02' shall only be accepted if an application associated
 * to the SD holding the key set is the selected or the targeted application". 'FF' "Not available" and the RFU and
 * proprietary values of Table 11-19 serve nobody.
 */
bool urdos_sd_record_for_holder(const urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, urdos_sd_record *record)
{
    if (!urdos_sd_record_read(fs, domain, version, id, record)) {
        return false;
    }
    if (!urdos_sd_key_access_allows(record->attr.access, true, false)) {
        urdos_wipe(record, sizeof(*record));
        return false;
    }
    return true;
}

bool urdos_sd_key_access_allows(uint8_t access, bool holder_targeted, bool associated_targeted)
{
    switch (access) {
    case URDOS_SD_ACCESS_ANY:
        return true;
    case URDOS_SD_ACCESS_DOMAIN:
        return holder_targeted;
    case URDOS_SD_ACCESS_APPLICATIONS:
        return associated_targeted;
    default:
        return false;
    }
}
