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
 * UrdOS: the SEMS Application (GP Amendment I v1.2, "Amd I", clauses 4.3, 4.5.1, 4.5.3, 4.7.1, 4.14 and chapter 6,
 * Annex A; rows A444, A445, A449, A459): its records on the platform's file system, SELECT (clause 6.3), GET DATA
 * (clause 6.1), STORE DATA (clause 6.4), the RAM of a script and the checks the OPEN makes on the virtual I/O.
 *
 * Its records (object kinds 26 to 29 of urdos/fs.h, owned by the platform's MF):
 * - URDOS_OBJECT_SEMS: the state of Table A-2, the associated domain and the credentials of clause 4.5.1 (SK.CA-SEMS.ENC
 *   with its identifier, PK.CA-SEMS.AUT with the CA-SEMS identifier and key identifier, SK.CASD.ECDSA);
 * - URDOS_OBJECT_SEMS_CERT: the certificates of the CASD keys SEMS_GET_DATA returns ('7F21' whole, two parts of 255);
 * - URDOS_OBJECT_SEMS_OWNER: what a script created and who: "The certificate holder identifier (tag '5F20') is saved by the
 *   OPEN during the creation of an Application" (clause 4.7.1.1), and the SP Device Application (clause 4.11);
 * - URDOS_OBJECT_SEMS_STATUS: the script execution status, "stored in Non-Volatile Memory on the SE" (clause 4.14).
 */
#include <string.h>

#include "internal.h"
#include "sems_card.h"
#include "urdos/cla.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/sd.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#define INS_GET_DATA 0xCAu
#define INS_PROCESS_SCRIPT 0xA0u
#define INS_STORE_DATA 0xE2u
#define TAG_DEVICE_ID 0x4Fu

/* The record of the application (URDOS_OBJECT_SEMS). */
#define AT_STATE 0u
#define AT_ASSOCIATED 1u
#define AT_HAVE 2u
#define AT_CA_ID 3u
#define AT_KEY_ID (AT_CA_ID + URDOS_SEMS_CA_ID_LEN)
#define AT_ENC_ID (AT_KEY_ID + URDOS_SEMS_KEY_ID_LEN)
#define AT_ENC_CURVE (AT_ENC_ID + URDOS_SEMS_ENC_ID_LEN)
#define AT_ENC (AT_ENC_CURVE + 1u)
#define AT_AUT_CURVE (AT_ENC + URDOS_SEMS_SCALAR_LEN)
#define AT_AUT (AT_AUT_CURVE + 1u)
#define AT_CASD_CURVE (AT_AUT + URDOS_SEMS_POINT_LEN)
#define AT_CASD (AT_CASD_CURVE + 1u)
#define RECORD_SIZE (AT_CASD + URDOS_SEMS_SCALAR_LEN)
#define HAVE_CREDENTIALS 0x01u

/* An owner record (URDOS_OBJECT_SEMS_OWNER): AID length, AID, what, holder, device digest; an ELF's License byte and version. */
#define OWNER_DEVICE (1u + 16u + 1u + URDOS_SEMS_HOLDER_LEN)
#define OWNER_LICENSE (OWNER_DEVICE + URDOS_SEMS_HASH_LEN)
#define OWNER_SIZE (OWNER_LICENSE + 3u)
/* The PERSO block's record (URDOS_OBJECT_SEMS_PERSO): the AID's length, the AID. */
#define PERSO_SIZE 17u
/* The status record (URDOS_OBJECT_SEMS_STATUS): the status of Table 6-3's '46'. */
#define STATUS_SIZE 1u

#define CERT_PART 255u
#define CERT_PARTS 2u

static const uint8_t INSTANCE_AID[URDOS_SEMS_INSTANCE_AID_LEN] = URDOS_SEMS_INSTANCE_AID;

urdos_fs *urdos_sems_fs(urdos_card *card)
{
    return card->platform != NULL ? &card->platform->fs : NULL;
}

static urdos_object find(const urdos_fs *fs, uint8_t kind, uint8_t variant)
{
    return urdos_fs_object_find_variant(fs, kind, urdos_fs_mf(fs), variant);
}

urdos_fs_error urdos_sems_make(urdos_fs *fs, uint8_t associated)
{
    uint8_t record[RECORD_SIZE];
    uint8_t status = 0x00u;
    urdos_object_info info;
    urdos_fs_error e;

    if (find(fs, URDOS_OBJECT_SEMS, 0u) != URDOS_OBJECT_NONE) {
        return URDOS_FS_ERR_DUPLICATE_FID;
    }
    memset(record, 0, sizeof(record));
    record[AT_STATE] = URDOS_SEMS_SELECTABLE;
    record[AT_ASSOCIATED] = associated;
    memset(&info, 0, sizeof(info));
    info.kind = (uint8_t)URDOS_OBJECT_SEMS;
    info.owner = urdos_fs_mf(fs);
    info.size = RECORD_SIZE;
    e = urdos_fs_object_create(fs, &info, record);
    if (e != URDOS_FS_OK) {
        return e;
    }
    info.kind = (uint8_t)URDOS_OBJECT_SEMS_STATUS;
    info.size = STATUS_SIZE;
    return urdos_fs_object_create(fs, &info, &status);
}

bool urdos_sems_present(const urdos_fs *fs, uint8_t *state, uint8_t *associated)
{
    urdos_object o;
    uint8_t head[2];

    if (fs == NULL || (o = find(fs, URDOS_OBJECT_SEMS, 0u)) == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, o, head, sizeof(head))) {
        return false;
    }
    if (state != NULL) {
        *state = head[AT_STATE];
    }
    if (associated != NULL) {
        *associated = head[AT_ASSOCIATED];
    }
    return true;
}

bool urdos_sems_credentials_read(const urdos_fs *fs, uint8_t *state, uint8_t *associated, urdos_sems_credentials *c)
{
    uint8_t record[RECORD_SIZE];
    urdos_object o;
    bool ok;

    if (fs == NULL || (o = find(fs, URDOS_OBJECT_SEMS, 0u)) == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, o, record, sizeof(record))) {
        return false;
    }
    *state = record[AT_STATE];
    *associated = record[AT_ASSOCIATED];
    ok = (record[AT_HAVE] & HAVE_CREDENTIALS) != 0u;
    memcpy(c->ca_id, &record[AT_CA_ID], URDOS_SEMS_CA_ID_LEN);
    memcpy(c->key_id, &record[AT_KEY_ID], URDOS_SEMS_KEY_ID_LEN);
    memcpy(c->enc_id, &record[AT_ENC_ID], URDOS_SEMS_ENC_ID_LEN);
    c->enc_curve = record[AT_ENC_CURVE];
    memcpy(c->enc_private, &record[AT_ENC], URDOS_SEMS_SCALAR_LEN);
    c->aut_curve = record[AT_AUT_CURVE];
    memcpy(c->aut_public, &record[AT_AUT], URDOS_SEMS_POINT_LEN);
    c->casd_curve = record[AT_CASD_CURVE];
    memcpy(c->casd_private, &record[AT_CASD], URDOS_SEMS_SCALAR_LEN);
    urdos_wipe(record, sizeof(record));
    return ok;
}

/* Whether CERT.CASD.ECDSA is there: the last of what PERSONALIZED asks (Table A-2). */
static bool casd_certificate_held(const urdos_fs *fs)
{
    return find(fs, URDOS_OBJECT_SEMS_CERT, 0x20u) != URDOS_OBJECT_NONE;
}

/* The state written: PERSONALIZED once the credentials and CERT.CASD.ECDSA are all there. */
static bool state_update(urdos_fs *fs)
{
    urdos_object o = find(fs, URDOS_OBJECT_SEMS, 0u);
    uint8_t have = 0u;
    uint8_t state;

    if (o == URDOS_OBJECT_NONE || !urdos_fs_object_read_at(fs, o, AT_HAVE, &have, 1u)) {
        return false;
    }
    state = ((have & HAVE_CREDENTIALS) != 0u && casd_certificate_held(fs)) ? URDOS_SEMS_PERSONALIZED : URDOS_SEMS_SELECTABLE;
    return urdos_fs_object_write(fs, o, AT_STATE, &state, 1u);
}

urdos_sw urdos_sems_personalize(urdos_fs *fs, const urdos_sems_credentials *c)
{
    uint8_t record[RECORD_SIZE];
    urdos_object o;
    uint8_t enc = urdos_sems_curve(c->enc_curve);
    uint8_t aut = urdos_sems_curve(c->aut_curve);
    uint8_t casd = urdos_sems_curve(c->casd_curve);
    urdos_sw sw = URDOS_SW_OK;

    if (fs == NULL || (o = find(fs, URDOS_OBJECT_SEMS, 0u)) == URDOS_OBJECT_NONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 4.6.3.1: keys of 256 bits on the curves of Table B-2 the card computes on; each key a key of its curve. */
    if (enc == (uint8_t)URDOS_RSP_CURVE_NONE || aut == (uint8_t)URDOS_RSP_CURVE_NONE || casd == (uint8_t)URDOS_RSP_CURVE_NONE ||
        urdos_ecc_private_check(c->enc_curve, c->enc_private, URDOS_SEMS_SCALAR_LEN) != URDOS_KEY_USABLE ||
        urdos_ecc_public_check(c->aut_curve, c->aut_public, URDOS_SEMS_POINT_LEN) != URDOS_KEY_USABLE ||
        urdos_ecc_private_check(c->casd_curve, c->casd_private, URDOS_SEMS_SCALAR_LEN) != URDOS_KEY_USABLE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_fs_object_read(fs, o, record, sizeof(record))) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    record[AT_HAVE] = (uint8_t)(record[AT_HAVE] | HAVE_CREDENTIALS);
    memcpy(&record[AT_CA_ID], c->ca_id, URDOS_SEMS_CA_ID_LEN);
    memcpy(&record[AT_KEY_ID], c->key_id, URDOS_SEMS_KEY_ID_LEN);
    memcpy(&record[AT_ENC_ID], c->enc_id, URDOS_SEMS_ENC_ID_LEN);
    record[AT_ENC_CURVE] = c->enc_curve;
    memcpy(&record[AT_ENC], c->enc_private, URDOS_SEMS_SCALAR_LEN);
    record[AT_AUT_CURVE] = c->aut_curve;
    memcpy(&record[AT_AUT], c->aut_public, URDOS_SEMS_POINT_LEN);
    record[AT_CASD_CURVE] = c->casd_curve;
    memcpy(&record[AT_CASD], c->casd_private, URDOS_SEMS_SCALAR_LEN);
    if (!urdos_fs_object_write(fs, o, 0u, record, (uint16_t)sizeof(record)) || !state_update(fs)) {
        sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    urdos_wipe(record, sizeof(record));
    return sw;
}

/* The variant of part `part` of the certificate `which` ('A0', '01', '03' of Table 7-36 are apart in their low 7 bits). */
static uint8_t cert_variant(uint8_t which, uint8_t part)
{
    return (uint8_t)((which & 0x7Fu) | (uint8_t)(part << 7));
}

static bool which_known(uint8_t which)
{
    return which == 0xA0u || which == 0x01u || which == 0x03u;
}

/* Table 4-9: CERT.CASD.ECDSA's members in their order, of their lengths ("'45' Var. ... '00' if SEMS Application is not implemented as SD"). */
static bool casd_ecdsa_read(const uint8_t *cert, size_t len)
{
    static const uint16_t ORDER[] = { 0x93u, 0x42u, 0x5F20u, 0x95u, 0x5F24u, 0x45u, 0x5F37u, 0x7F49u };
    static const uint8_t MIN[] = { 16u, 1u, 1u, 1u, 4u, 1u, 64u, 67u };
    static const uint8_t MAX[] = { 16u, 16u, 16u, 1u, 4u, 16u, 64u, 71u };
    urdos_der_item outer;
    urdos_der_item item;
    size_t at = 0u;
    size_t in = 0u;
    unsigned i = 0u;

    if (urdos_der_in_next(cert, len, &at, &outer) != URDOS_DER_IN_ITEM || outer.tag != URDOS_DER_TAG(0x60u, 0x21u) || at != len) {
        return false;
    }
    while (urdos_der_in_next(outer.value, outer.length, &in, &item) == URDOS_DER_IN_ITEM) {
        uint16_t tag = ORDER[i < 8u ? i : 7u];
        urdos_der_tag want = tag > 0xFFu ? URDOS_DER_TAG((uint8_t)(tag >> 8) & 0xE0u, tag & 0xFFu) : URDOS_DER_TAG((uint8_t)tag & 0xE0u, tag & 0x1Fu);

        if (i >= 8u || item.tag != want || item.length < MIN[i] || item.length > MAX[i]) {
            return false;
        }
        if ((tag == 0x95u && item.value[0] != 0x82u) || (tag == 0x7F49u && (item.value[0] != 0x86u || item.value[1] != 65u || item.value[2] != 0x04u))) {
            return false;
        }
        i++;
    }
    return i == 8u && in == outer.length;
}

urdos_sw urdos_sems_put_certificate(urdos_fs *fs, uint8_t which, const uint8_t *cert, size_t len)
{
    urdos_object_info info;
    uint8_t part;

    if (fs == NULL || find(fs, URDOS_OBJECT_SEMS, 0u) == URDOS_OBJECT_NONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!which_known(which) || cert == NULL || len == 0u || len > (size_t)CERT_PART * CERT_PARTS || (which == 0xA0u && !casd_ecdsa_read(cert, len))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (part = 0u; part < CERT_PARTS; part++) {
        urdos_object o = find(fs, URDOS_OBJECT_SEMS_CERT, cert_variant(which, part));

        if (o != URDOS_OBJECT_NONE && urdos_fs_object_delete(fs, o) != URDOS_FS_OK) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    memset(&info, 0, sizeof(info));
    info.kind = (uint8_t)URDOS_OBJECT_SEMS_CERT;
    info.owner = urdos_fs_mf(fs);
    for (part = 0u; (size_t)part * CERT_PART < len; part++) {
        size_t n = len - (size_t)part * CERT_PART;

        info.variant = cert_variant(which, part);
        info.size = (uint16_t)(n > CERT_PART ? CERT_PART : n);
        if (urdos_fs_object_create(fs, &info, &cert[(size_t)part * CERT_PART]) != URDOS_FS_OK) {
            /* No half certificate stays: the part made before goes again. */
            urdos_object first = part != 0u ? find(fs, URDOS_OBJECT_SEMS_CERT, cert_variant(which, 0u)) : URDOS_OBJECT_NONE;

            if (first != URDOS_OBJECT_NONE) {
                (void)urdos_fs_object_delete(fs, first);
            }
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    return state_update(fs) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

bool urdos_sems_certificate(const urdos_fs *fs, uint8_t which, uint16_t at, uint8_t *out, uint16_t len, uint16_t *total)
{
    urdos_object o[CERT_PARTS];
    urdos_object_info info;
    uint16_t size[CERT_PARTS] = { 0u, 0u };
    uint8_t part;
    uint16_t done = 0u;

    if (fs == NULL || !which_known(which)) {
        return false;
    }
    for (part = 0u; part < CERT_PARTS; part++) {
        o[part] = find(fs, URDOS_OBJECT_SEMS_CERT, cert_variant(which, part));
        if (o[part] != URDOS_OBJECT_NONE && urdos_fs_object_info(fs, o[part], &info)) {
            size[part] = info.size;
        }
    }
    if (size[0] == 0u) {
        return false;
    }
    *total = (uint16_t)(size[0] + size[1]);
    if ((uint32_t)at + len > *total) {
        return false;
    }
    while (done < len) {
        uint16_t pos = (uint16_t)(at + done);
        uint8_t p = (uint8_t)(pos < size[0] ? 0u : 1u);
        uint16_t off = p == 0u ? pos : (uint16_t)(pos - size[0]);
        uint16_t n = (uint16_t)(size[p] - off);

        n = n > (uint16_t)(len - done) ? (uint16_t)(len - done) : n;
        if (!urdos_fs_object_read_at(fs, o[p], off, &out[done], n)) {
            return false;
        }
        done = (uint16_t)(done + n);
    }
    return true;
}

bool urdos_sems_serial_number(const urdos_fs *fs, uint8_t *out, size_t room, size_t *len)
{
    uint8_t cert[CERT_PART * CERT_PARTS];
    uint16_t total = 0u;
    urdos_der_item outer;
    urdos_der_item item;
    const uint8_t *serial = NULL;
    const uint8_t *ca = NULL;
    size_t ca_len = 0u;
    size_t at = 0u;
    size_t in = 0u;

    if (!urdos_sems_certificate(fs, 0xA0u, 0u, cert, 0u, &total) || !urdos_sems_certificate(fs, 0xA0u, 0u, cert, total, &total) ||
        urdos_der_in_next(cert, total, &at, &outer) != URDOS_DER_IN_ITEM) {
        return false;
    }
    while (urdos_der_in_next(outer.value, outer.length, &in, &item) == URDOS_DER_IN_ITEM) {
        if (item.tag == URDOS_DER_TAG(0x80u, 0x13u)) {
            serial = item.value;
        } else if (item.tag == URDOS_DER_TAG(0x40u, 0x02u)) {
            ca = item.value;
            ca_len = item.length;
        }
    }
    if (serial == NULL || ca == NULL || ca_len + URDOS_SEMS_SERIAL_LEN > room) {
        return false;
    }
    /* Clause 7.17.2: "the concatenation of the CERT.CASD.ECDSA CA identifier, set in tag '42', with the ... serial number, set in tag '93'". */
    memcpy(out, ca, ca_len);
    memcpy(&out[ca_len], serial, URDOS_SEMS_SERIAL_LEN);
    *len = ca_len + URDOS_SEMS_SERIAL_LEN;
    return true;
}

/* ---- the owners ---- */

static void owner_code(const urdos_sems_owner *o, uint8_t raw[OWNER_SIZE])
{
    memset(raw, 0, OWNER_SIZE);
    raw[0] = o->aid_len;
    memcpy(&raw[1], o->aid, o->aid_len);
    raw[17] = o->what;
    memcpy(&raw[18], o->holder, URDOS_SEMS_HOLDER_LEN);
    memcpy(&raw[OWNER_DEVICE], o->device, URDOS_SEMS_HASH_LEN);
    raw[OWNER_LICENSE] = o->license;
    raw[OWNER_LICENSE + 1u] = o->version[0];
    raw[OWNER_LICENSE + 2u] = o->version[1];
}

static void owner_decode(const uint8_t raw[OWNER_SIZE], urdos_sems_owner *o)
{
    memset(o, 0, sizeof(*o));
    o->aid_len = raw[0] > 16u ? 16u : raw[0];
    memcpy(o->aid, &raw[1], o->aid_len);
    o->what = raw[17];
    memcpy(o->holder, &raw[18], URDOS_SEMS_HOLDER_LEN);
    memcpy(o->device, &raw[OWNER_DEVICE], URDOS_SEMS_HASH_LEN);
    o->license = raw[OWNER_LICENSE];
    o->version[0] = raw[OWNER_LICENSE + 1u];
    o->version[1] = raw[OWNER_LICENSE + 2u];
}

/* The variant of the owner record of `aid`, or the first free one (`*free_variant`); false when `aid` has none. */
static bool owner_slot(const urdos_fs *fs, const uint8_t *aid, size_t aid_len, uint8_t *variant, uint8_t *free_variant, bool *has_free)
{
    unsigned v;

    *has_free = false;
    for (v = 0u; v < URDOS_OBJECT_SLOTS; v++) {
        urdos_object o = find(fs, URDOS_OBJECT_SEMS_OWNER, (uint8_t)v);
        uint8_t head[17];

        if (o == URDOS_OBJECT_NONE) {
            if (!*has_free) {
                *free_variant = (uint8_t)v;
                *has_free = true;
            }
            continue;
        }
        if (aid != NULL && urdos_fs_object_read(fs, o, head, sizeof(head)) && head[0] == aid_len && memcmp(&head[1], aid, aid_len) == 0) {
            *variant = (uint8_t)v;
            return true;
        }
    }
    return false;
}

urdos_sw urdos_sems_owner_put(urdos_fs *fs, const urdos_sems_owner *o)
{
    uint8_t raw[OWNER_SIZE];
    uint8_t variant = 0u;
    uint8_t free_variant = 0u;
    bool has_free;
    urdos_object_info info;

    if (fs == NULL || o->aid_len < 5u || o->aid_len > 16u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    owner_code(o, raw);
    if (owner_slot(fs, o->aid, o->aid_len, &variant, &free_variant, &has_free)) {
        return urdos_fs_object_write(fs, find(fs, URDOS_OBJECT_SEMS_OWNER, variant), 0u, raw, OWNER_SIZE) ? URDOS_SW_OK
                                                                                                              : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (!has_free) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    memset(&info, 0, sizeof(info));
    info.kind = (uint8_t)URDOS_OBJECT_SEMS_OWNER;
    info.variant = free_variant;
    info.owner = urdos_fs_mf(fs);
    info.size = OWNER_SIZE;
    return urdos_fs_object_create(fs, &info, raw) == URDOS_FS_OK ? URDOS_SW_OK : URDOS_SW_NOT_ENOUGH_MEMORY;
}

bool urdos_sems_owner_find(const urdos_fs *fs, const uint8_t *aid, size_t aid_len, urdos_sems_owner *o)
{
    uint8_t raw[OWNER_SIZE];
    uint8_t variant = 0u;
    uint8_t free_variant;
    bool has_free;

    if (fs == NULL || aid == NULL || aid_len == 0u || aid_len > 16u || !owner_slot(fs, aid, aid_len, &variant, &free_variant, &has_free) ||
        !urdos_fs_object_read(fs, find(fs, URDOS_OBJECT_SEMS_OWNER, variant), raw, OWNER_SIZE)) {
        return false;
    }
    owner_decode(raw, o);
    return true;
}

bool urdos_sems_owner_drop(urdos_fs *fs, const uint8_t *aid, size_t aid_len)
{
    uint8_t variant = 0u;
    uint8_t free_variant;
    bool has_free;

    if (fs == NULL || aid == NULL || aid_len == 0u || aid_len > 16u || !owner_slot(fs, aid, aid_len, &variant, &free_variant, &has_free)) {
        return false;
    }
    return urdos_fs_object_delete(fs, find(fs, URDOS_OBJECT_SEMS_OWNER, variant)) == URDOS_FS_OK;
}

/* An entry of the object table a creation can take: one past the count, or one a deletion freed (no object in it). */
static bool object_entry_free(const urdos_fs *fs)
{
    urdos_object_info info;
    urdos_object i;

    if (fs->object_count < fs->object_capacity) {
        return true;
    }
    for (i = 0u; i < fs->object_count; i++) {
        if (!urdos_fs_object_info(fs, i, &info)) {
            return true;
        }
    }
    return false;
}

bool urdos_sems_owner_room(const urdos_fs *fs, const uint8_t *aid, size_t aid_len)
{
    uint8_t variant = 0u;
    uint8_t free_variant = 0u;
    bool has_free = false;

    if (fs == NULL || aid == NULL || aid_len < 5u || aid_len > 16u) {
        return false;
    }
    if (owner_slot(fs, aid, aid_len, &variant, &free_variant, &has_free)) {
        return true;
    }
    /* A new record: a free variant, an entry of the object table (the platform's capacity) and room for its content. */
    return has_free && object_entry_free(fs) && urdos_fs_room(fs) >= OWNER_SIZE;
}

/* ---- the PERSO block's Current Personalized Application AID (clause 4.10) ---- */

bool urdos_sems_perso_aid(const urdos_fs *fs, uint8_t aid[16], uint8_t *aid_len)
{
    uint8_t raw[PERSO_SIZE];
    urdos_object o;

    *aid_len = 0u;
    if (fs == NULL) {
        return false;
    }
    o = find(fs, URDOS_OBJECT_SEMS_PERSO, 0u);
    /* No record: the AID is empty ("If the Current Personalized Application AID is empty"). */
    if (o == URDOS_OBJECT_NONE) {
        return true;
    }
    if (!urdos_fs_object_read(fs, o, raw, PERSO_SIZE) || raw[0] > 16u) {
        return false;
    }
    *aid_len = raw[0];
    memcpy(aid, &raw[1], raw[0]);
    return true;
}

bool urdos_sems_perso_put(urdos_fs *fs, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t raw[PERSO_SIZE];
    urdos_object_info info;
    urdos_object o;

    if (fs == NULL || aid_len > 16u) {
        return false;
    }
    o = find(fs, URDOS_OBJECT_SEMS_PERSO, 0u);
    /* Cleared: the record goes, so that a script with no PERSO block leaves the store as it found it. */
    if (aid_len == 0u) {
        return o == URDOS_OBJECT_NONE || urdos_fs_object_delete(fs, o) == URDOS_FS_OK;
    }
    memset(raw, 0, sizeof(raw));
    raw[0] = aid_len;
    memcpy(&raw[1], aid, aid_len);
    if (o != URDOS_OBJECT_NONE) {
        return urdos_fs_object_write(fs, o, 0u, raw, PERSO_SIZE);
    }
    memset(&info, 0, sizeof(info));
    info.kind = (uint8_t)URDOS_OBJECT_SEMS_PERSO;
    info.variant = 0u;
    info.owner = urdos_fs_mf(fs);
    info.size = PERSO_SIZE;
    return urdos_fs_object_create(fs, &info, raw) == URDOS_FS_OK;
}

uint16_t urdos_sems_owner_count(const urdos_fs *fs, const uint8_t holder[URDOS_SEMS_HOLDER_LEN], uint8_t what)
{
    uint16_t n = 0u;
    unsigned v;

    for (v = 0u; fs != NULL && v < URDOS_OBJECT_SLOTS; v++) {
        urdos_object o = find(fs, URDOS_OBJECT_SEMS_OWNER, (uint8_t)v);
        uint8_t raw[OWNER_SIZE];

        if (o != URDOS_OBJECT_NONE && urdos_fs_object_read(fs, o, raw, OWNER_SIZE) && raw[17] == what &&
            memcmp(&raw[18], holder, URDOS_SEMS_HOLDER_LEN) == 0) {
            n++;
        }
    }
    return n;
}

/* ---- the script's status (clause 4.14) ---- */

bool urdos_sems_status_put(urdos_card *card, uint8_t status)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_object o = fs != NULL ? find(fs, URDOS_OBJECT_SEMS_STATUS, 0u) : URDOS_OBJECT_NONE;
    uint8_t now = 0xFFu;

    if (o == URDOS_OBJECT_NONE) {
        return false;
    }
    /* Written on a change only: a script's commands do not each write the store. */
    if (urdos_fs_object_read(fs, o, &now, 1u) && now == status) {
        return true;
    }
    return urdos_fs_object_write(fs, o, 0u, &status, 1u);
}

/* ---- the OPEN's virtual I/O ---- */

urdos_sw urdos_sems_forward_check(const urdos_sems_forward *f)
{
    /* Clause 4.7.1.2: "The OPEN shall return '6999' if no Application selection took place beforehand through the SEMS_SELECT". */
    if (!f->selected) {
        return URDOS_SEMS_SW_NOT_SELECTED;
    }
    if (!f->from_sems || !f->registered || !f->selectable) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (f->security_domain && !f->created_by_script && !f->associated) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

bool urdos_sems_trusts(urdos_card *card, const uint8_t *aid, size_t aid_len)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_sems_owner o;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    urdos_sd sd;

    if (fs == NULL || aid == NULL || !card->sems.open || !urdos_sems_present(fs, &state, &associated)) {
        return false;
    }
    /* Clause 4.7.1.1: "Initially, the SEMS Application has a trust relationship only with the Security Domain associated". */
    if (urdos_sd_read(fs, associated, &sd) && sd.aid_len == aid_len && memcmp(sd.aid, aid, aid_len) == 0) {
        return true;
    }
    /* "an Application that is not associated with a certificate holder never trusts a SEMS script". */
    return urdos_sems_owner_find(fs, aid, aid_len, &o) && o.what != (uint8_t)URDOS_SEMS_OWNED_ELF &&
           urdos_same_octets(o.holder, card->sems.holder, URDOS_SEMS_HOLDER_LEN);
}

uint8_t urdos_sems_security_level(urdos_card *card, const uint8_t *aid, size_t aid_len)
{
    return urdos_sems_trusts(card, aid, aid_len)
               ? (uint8_t)(URDOS_SEMS_LEVEL_AUTHENTICATED | URDOS_SEMS_LEVEL_C_MAC | URDOS_SEMS_LEVEL_C_DECRYPTION)
               : 0x00u;
}

/* ---- the RAM ---- */

void urdos_sems_session_end(urdos_card *card)
{
    urdos_sems_ram *s = &card->sems;

    s->open = false;
    s->bound_elsewhere = false;
    s->chain = 0u;
    s->rights_count = 0u;
    urdos_wipe(s->key, sizeof(s->key));
    urdos_wipe(s->hash, sizeof(s->hash));
    urdos_wipe(s->point, sizeof(s->point));
    urdos_wipe(s->holder, sizeof(s->holder));
    urdos_wipe(s->rights, sizeof(s->rights));
    memset(s->rights_len, 0, sizeof(s->rights_len));
    s->installed_len = 0u;
    s->get_data_at = 0u;
    s->get_data_which = 0u;
    /*
     * What the commands of a session left. Clause 4.7.1.2: "At the end of a SEMS script, the Application currently
     * selected on the virtual I/O interface becomes deselected"; a PERSO block and a load are a script's.
     */
    urdos_sems_target_drop(card);
    s->last = (uint8_t)URDOS_SEMS_CMD_COUNT;
    s->load = (uint8_t)URDOS_SEMS_LOAD_NONE;
    s->load_aid_len = 0u;
    s->perso = false;
    s->perso_skip = false;
    /* A SEMS_PULL_KEY_GP's data or response, and a SEMS_BEGIN_MANAGE_ELF_UPGRADE block, are a script's too. */
    s->gp_state = (uint8_t)URDOS_SEMS_GP_NONE;
    s->gp_len = 0u;
    s->gp_at = 0u;
    urdos_wipe(s->gp, sizeof(s->gp));
    s->elf_block = (uint8_t)URDOS_SEMS_ELF_NONE;
    s->elf_start_more = false;
}

void urdos_sems_clear(urdos_card *card)
{
    /* At the card session's end the domains' own contexts end with it (core/src/card.c): the Target is forgotten alone. */
    card->sems.target = false;
    urdos_sems_session_end(card);
    urdos_wipe(&card->sems, sizeof(card->sems));
}

void urdos_sems_undo(urdos_card *card)
{
    /*
     * A command whose writes the store did not keep: what the session learnt from it rests on them (the status, a key set
     * written, an entity recorded). The session ends; the agent starts the script again (clause 4.14).
     */
    if (card->sems.open || card->sems.chain != 0u) {
        urdos_sems_session_end(card);
        card->sems.previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
    }
}

void urdos_sems_rights_of(const urdos_card *card, urdos_sems_rights *r)
{
    uint8_t i;

    memset(r, 0, sizeof(*r));
    r->count = card->sems.rights_count > URDOS_SEMS_CHAIN_MAX ? URDOS_SEMS_CHAIN_MAX : card->sems.rights_count;
    for (i = 0u; i < r->count; i++) {
        r->value[i] = card->sems.rights[i];
        r->len[i] = card->sems.rights_len[i];
    }
}

void urdos_sems_installed(urdos_card *card, const uint8_t *aid, size_t aid_len)
{
    if (aid == NULL || aid_len > sizeof(card->sems.installed)) {
        card->sems.installed_len = 0u;
        return;
    }
    memcpy(card->sems.installed, aid, aid_len);
    card->sems.installed_len = (uint8_t)aid_len;
}

/* ---- SELECT (clause 6.3) ---- */

bool urdos_sems_selected(const urdos_selection *sel)
{
    return sel->application == (uint8_t)URDOS_APPLICATION_SEMS;
}

urdos_sw urdos_sems_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_sems_credentials c;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    uint8_t *b = resp->buf;
    bool personalized;

    *mine = false;
    /* Table 6-9: "AID of the SEMS Application or of the SEMS Updater"; the Updater is not on this card (row A461). */
    if (fs == NULL || cmd->data_len != URDOS_SEMS_INSTANCE_AID_LEN || memcmp(cmd->data, INSTANCE_AID, URDOS_SEMS_INSTANCE_AID_LEN) != 0 ||
        !urdos_sems_present(fs, &state, &associated)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    *mine = true;
    /* GP CIC v2.1 clause 5.12.2.2 (page 71): [next occurrence] with no [first or only occurrence] since the card reset. */
    if (cmd->p2 != 0x00u && !card->gp_first_selected) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Table 6-10: b4 b3 '00' (return FCI), b2 b1 '00' or '10'; cmd_select.c hands over P2 '00' and '02' alone. */
    personalized = urdos_sems_credentials_read(fs, &state, &associated, &c);
    /* Clause 4.6.2.1: "The processing of SELECT command of the SEMS Application" ends the authentication session. */
    urdos_sems_session_end(card);
    card->sems.previous = (uint8_t)URDOS_SEMS_PREVIOUS_NONE;
    card->sems.in_len = 0u;
    card->sems.device_given = false;
    /* Table 6-11: '6F' of 50 with '84' the AID, '9F08' the version, '65' with '42' and '45' (before they are personalized). */
    b[0] = 0x6Fu;
    b[1] = 50u;
    b[2] = 0x84u;
    b[3] = URDOS_SEMS_INSTANCE_AID_LEN;
    memcpy(&b[4], INSTANCE_AID, URDOS_SEMS_INSTANCE_AID_LEN);
    b[17] = 0x9Fu;
    b[18] = 0x08u;
    b[19] = 2u;
    b[20] = URDOS_SEMS_VERSION_HI;
    b[21] = URDOS_SEMS_VERSION_LO;
    b[22] = 0x65u;
    b[23] = 28u;
    b[24] = 0x42u;
    b[25] = URDOS_SEMS_CA_ID_LEN;
    memcpy(&b[26], personalized ? c.ca_id : (const uint8_t *)"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", URDOS_SEMS_CA_ID_LEN);
    b[42] = 0x45u;
    b[43] = URDOS_SEMS_KEY_ID_LEN;
    memcpy(&b[44], personalized ? c.key_id : (const uint8_t *)"\0\0\0\0\0\0\0", URDOS_SEMS_KEY_ID_LEN);
    resp->len = 52u;
    urdos_wipe(&c, sizeof(c));
    if (card->isdr.collecting && card->isdr.channel == card->channel) {
        urdos_isdr_clear(card);
    }
    urdos_domain_session_end(card, card->channel);
    card->sel.application = (uint8_t)URDOS_APPLICATION_SEMS;
    card->sel.domain = 0u;
    card->sel.domain_platform = true;
    return URDOS_SW_OK;
}

/* ---- GET DATA (clause 6.1) ---- */

static urdos_sw get_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_sems_credentials c;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    uint8_t status = 0u;
    urdos_object o;
    bool personalized;
    const uint8_t *value = NULL;
    uint8_t len = 0u;

    /* Table 6-1: P1 '00'; "The data field of the GET DATA command is empty". */
    if (cmd->p1 != 0x00u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    personalized = urdos_sems_credentials_read(fs, &state, &associated, &c);
    switch (cmd->p2) {
    case 0x43u:
        value = c.enc_id;
        len = URDOS_SEMS_ENC_ID_LEN;
        break;
    case 0x42u:
        value = c.ca_id;
        len = URDOS_SEMS_CA_ID_LEN;
        break;
    case 0x45u:
        value = c.key_id;
        len = URDOS_SEMS_KEY_ID_LEN;
        break;
    case 0x46u:
        o = find(fs, URDOS_OBJECT_SEMS_STATUS, 0u);
        if (o == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, o, &status, 1u)) {
            urdos_wipe(&c, sizeof(c));
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        value = &status;
        len = 1u;
        personalized = true;
        break;
    default:
        break;
    }
    /* Table 6-4: "Reference data not found": a P2 Table 6-2 lacks, or an object not personalized yet. */
    if (value == NULL || !personalized) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    resp->buf[0] = cmd->p2;
    resp->buf[1] = len;
    memcpy(&resp->buf[2], value, len);
    resp->len = (uint16_t)(2u + len);
    urdos_wipe(&c, sizeof(c));
    return URDOS_SW_OK;
}

/* ---- STORE DATA (clause 6.4) ---- */

static urdos_sw store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_der_item item;
    size_t at = 0u;
    uint8_t state = 0u;

    (void)resp;
    /* Clause 6.4.2: "The SEMS Application Life Cycle state shall be PERSONALIZED". */
    if (!urdos_sems_present(fs, &state, NULL) || state != URDOS_SEMS_PERSONALIZED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 6-15: "Wrong P1-P2". */
    if (cmd->p1 != 0x00u || cmd->p2 != 0x00u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Table 6-15: "The provided tag is unknown; i.e. other than '4F'. The tag length is wrong." One '4F', nothing else. */
    if (cmd->data == NULL || urdos_der_in_next(cmd->data, cmd->data_len, &at, &item) != URDOS_DER_IN_ITEM ||
        item.tag != URDOS_DER_TAG(0x40u, 0x0Fu) || at != cmd->data_len || item.length == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_sha256(item.value, item.length, card->sems.device)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Clause 4.6.2.1: "Successful processing of the STORE DATA command" ends the session; "not closed if the processing ... fails". */
    urdos_sems_session_end(card);
    card->sems.device_given = true;
    card->sems.previous = (uint8_t)URDOS_SEMS_PREVIOUS_DEVICE_ID;
    return URDOS_SW_OK;
}

static urdos_sw unknown(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)card;
    (void)cmd;
    (void)resp;
    return URDOS_SW_INS_NOT_SUPPORTED;
}

bool urdos_sems_route(urdos_card *card, const urdos_command *cmd, bool runtime, int *index, urdos_cmd_impl *impl)
{
    urdos_cla cla = urdos_cla_decode(cmd->cla);

    /* Tables 6-1, 6-5, 6-13: CLA '80' to '83' or 'C0' to 'CF', the GlobalPlatform class without secure messaging. */
    if (!urdos_sems_selected(&card->sel) || runtime || cla.group != URDOS_CLA_GROUP_PROPRIETARY || cla.secure_messaging) {
        return false;
    }
    *index = (int)URDOS_CMD_COUNT;
    impl->p3_use = (uint8_t)URDOS_P3_IS_LC;
    if (cmd->ins == INS_GET_DATA) {
        impl->handler = get_data;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LE;
    } else if (cmd->ins == INS_PROCESS_SCRIPT) {
        impl->handler = urdos_sems_process_script;
    } else if (cmd->ins == INS_STORE_DATA) {
        impl->handler = store_data;
    } else {
        impl->handler = unknown;
    }
    return true;
}

bool urdos_sems_keeps_sequence(const urdos_card *card, uint8_t cla, uint8_t ins)
{
    urdos_cla c = urdos_cla_decode(cla);

    return urdos_sems_selected(&card->sel) && c.group == URDOS_CLA_GROUP_PROPRIETARY && !c.secure_messaging && ins == INS_PROCESS_SCRIPT;
}

bool urdos_sems_p3_is_le(uint8_t ins)
{
    return ins == INS_GET_DATA;
}
