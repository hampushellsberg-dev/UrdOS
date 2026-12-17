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
 * UrdOS: the SEMS commands of Table 7-2 (GP Amendment I v1.2, "Amd I", chapter 7, pages 75-76, 91-93 and
 * 102-104; rows A451 and the dispatcher of A467): one decrypted command, its tag looked up in Table 7-2, executed when this
 * card builds it (urdos/sems.h URDOS_SEMS_COMMAND_ROWS gives the others their reason) and answered '6F12' when not.
 *
 * Built here: SEMS_GET_DATA (clauses 7.15 and 7.16: the certificates of the CASD keys, 245 octets at a time) and
 * SEMS_PULL_KEY (clauses 4.8.2.1 and 7.11: the on-board key RGK, the SCP03 keys of Amd A clause 3.5.2 put into the SD the
 * script created, RGK enciphered under a semi-static ECDH key and signed with SK.CASD.ECDSA).
 */
#include <string.h>

#include "internal.h"
#include "sd_key.h"
#include "sems_card.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/elf_upgrade.h"
#include "urdos/mask.h"
#include "urdos/rsp_pki.h"
#include "urdos/sd.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#define AID_MIN 5u
#define AID_MAX 16u
#define KEY_TYPE_SCP02 0x82u
#define KEY_TYPE_SCP03 0x88u
#define KEY_TYPE_AES 0x88u
#define RGK_LEN 16u
#define SERIAL_MAX (16u + URDOS_SEMS_SERIAL_LEN)
#define TAG_CRITERIA 0x90u
/* KVN '00' ("a new key or group of keys is being added") without a version given: the first SCP03 version (CIC v2.1 Table 4-1). */
#define KVN_NEW_DEFAULT 0x30u

static const uint8_t TAGS[URDOS_SEMS_CMD_COUNT] = {
#define X(tag, name, built, why) (tag),
    URDOS_SEMS_COMMAND_ROWS(X)
#undef X
};

static const bool BUILT[URDOS_SEMS_CMD_COUNT] = {
#define X(tag, name, built, why) (built),
    URDOS_SEMS_COMMAND_ROWS(X)
#undef X
};

urdos_sems_command urdos_sems_command_of(uint8_t tag)
{
    unsigned i;

    for (i = 0u; i < (unsigned)URDOS_SEMS_CMD_COUNT; i++) {
        if (TAGS[i] == tag) {
            return (urdos_sems_command)i;
        }
    }
    return URDOS_SEMS_CMD_COUNT;
}

uint8_t urdos_sems_command_tag(urdos_sems_command row)
{
    return row < URDOS_SEMS_CMD_COUNT ? TAGS[row] : 0u;
}

bool urdos_sems_command_built(urdos_sems_command row)
{
    /* SEMS_BEGIN_MANAGE_ELF_UPGRADE and SEMS_END_MANAGE_ELF_UPGRADE drive GP Amendment H's process, which is switched. */
    if (row == URDOS_SEMS_CMD_BEGIN_MANAGE_ELF_UPGRADE || row == URDOS_SEMS_CMD_END_MANAGE_ELF_UPGRADE) {
        return urdos_elf_upgrade_on();
    }
    return row < URDOS_SEMS_CMD_COUNT && BUILT[row];
}

/* ---- SEMS_GET_DATA (clauses 7.15 and 7.16) ---- */

static urdos_sw send_certificate(urdos_card *card, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sems_ram *s = &card->sems;
    uint16_t total = 0u;
    uint16_t n;

    if (!urdos_sems_certificate(urdos_sems_fs(card), s->get_data_which, 0u, out, 0u, &total) || s->get_data_at > total) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 7.16.4: "The command returns at maximum the next 245 bytes. It may return 0 bytes if there is no remaining byte." */
    n = (uint16_t)(total - s->get_data_at);
    n = n > URDOS_SEMS_GET_DATA_CHUNK ? (uint16_t)URDOS_SEMS_GET_DATA_CHUNK : n;
    if (n > room || !urdos_sems_certificate(urdos_sems_fs(card), s->get_data_which, s->get_data_at, out, n, &total)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    s->get_data_at = (uint16_t)(s->get_data_at + n);
    *out_len = n;
    return URDOS_SW_OK;
}

static urdos_sw get_data(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sems_ram *s = &card->sems;
    uint8_t which = 0xA0u;
    uint16_t total = 0u;
    size_t at;

    if (len == 0u) {
        /* Clause 7.16.2: "The previous SEMS command shall be a successfully executed SEMS_GET_DATA"; Table 7-38 '6985'. */
        return s->get_data_which != 0u ? send_certificate(card, out, room, out_len) : URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->get_data_which = 0u;
    /* Table 7-34: DOid length (1), DOid (1 or 2); Table 7-37 '6A80' "Wrong length of DOid". */
    if (v[0] != 1u && v[0] != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if ((size_t)1u + v[0] > len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-35: '7F21' alone; '6A88' "Unknown Data Object ID". */
    if (v[0] != 2u || v[1] != 0x7Fu || v[2] != 0x21u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    at = 3u;
    if (at < len) {
        /* Search criteria length (O) and the '90' TLV of Table 7-36 (C): '6A80' for a length or format that does not hold. */
        if (v[at] != len - at - 1u || v[at] != 3u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (v[at + 1u] != TAG_CRITERIA) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (v[at + 2u] != 1u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        which = v[at + 3u];
        /* "'01': CERT.CASD.AUT, '03': CERT.CASD.ECKA, 'A0': CERT.CASD.ECDSA"; '6A88' "Unknown value in the search criteria data field". */
        if (which != 0x01u && which != 0x03u && which != 0xA0u) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
    }
    /* Table 7-37 '6985': "Requested data has not been personalized". */
    if (!urdos_sems_certificate(urdos_sems_fs(card), which, 0u, out, 0u, &total)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    s->get_data_which = which;
    s->get_data_at = 0u;
    return send_certificate(card, out, room, out_len);
}

/* ---- SEMS_PULL_KEY (clauses 4.8.2.1 and 7.11) ---- */

/* Amd A v1.2 clause 3.5.2: "AES(RGK)[ 'FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF 0i' ]" for KENC, KMAC, KDEK. */
static bool derive_keys(const uint8_t rgk[RGK_LEN], uint8_t keys[3][URDOS_SEMS_AES_LEN])
{
    uint8_t block[URDOS_SEMS_AES_LEN];
    uint8_t i;
    bool ok = true;

    for (i = 0u; i < 3u && ok; i++) {
        memset(block, 0xFF, sizeof(block));
        block[URDOS_SEMS_AES_LEN - 1u] = (uint8_t)(i + 1u);
        /* A424: RGK masked under the command's masks (urdos/mask.h). */
        ok = urdos_mask_aes_cbc(rgk, RGK_LEN, false, block, sizeof(block), keys[i]);
    }
    return ok;
}

/* The three keys into the domain as one SCP03 key set of `version`, identifiers '01' to '03' (GPCS v2.4 clause 11.8.2.3). */
static urdos_sw keys_keep(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t version, const uint8_t keys[3][URDOS_SEMS_AES_LEN])
{
    urdos_sd_key key;
    uint8_t i;
    urdos_sw sw = URDOS_SW_OK;

    for (i = 0u; i < 3u && sw == URDOS_SW_OK; i++) {
        memset(&key, 0, sizeof(key));
        key.type = KEY_TYPE_AES;
        key.len = URDOS_SEMS_AES_LEN;
        memcpy(key.data, keys[i], URDOS_SEMS_AES_LEN);
        sw = urdos_sd_keyset_keep(card, fs, domain, version, (uint8_t)(i + 1u), &key, false);
    }
    urdos_wipe(&key, sizeof(key));
    return sw;
}

static urdos_sw pull_key(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sems_ram *s = &card->sems;
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_sems_credentials c;
    const uint8_t *ssd;
    const uint8_t *pk;
    uint8_t ssd_len;
    uint8_t kvn;
    uint8_t domain = 0u;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    uint8_t curve;
    uint8_t rgk[RGK_LEN];
    uint8_t keys[3][URDOS_SEMS_AES_LEN];
    uint8_t r[URDOS_RSP_PRIVATE_LEN];
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t k[URDOS_SEMS_AES_LEN];
    uint8_t serial[SERIAL_MAX];
    uint8_t rs[URDOS_RSP_SIGNATURE_LEN];
    size_t serial_len = 0u;
    size_t at;
    size_t n = 0u;
    urdos_sw sw = URDOS_SW_OK;

    /* Table 7-19: Logical Channel ID (RFU), KVN of the parent SD, its AID (5..16), the SSD AID (5..16), KVN, Key Type, Key Length, PK.SP.ENC.S4 (65). */
    if (len < 3u || v[2] < AID_MIN || v[2] > AID_MAX || len < 4u + v[2]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    at = 3u + v[2];
    ssd_len = v[at];
    if (ssd_len < AID_MIN || ssd_len > AID_MAX || len != at + 1u + ssd_len + 4u + URDOS_SEMS_POINT_LEN) {
        return URDOS_SW_INCORRECT_DATA;
    }
    ssd = &v[at + 1u];
    at += 1u + ssd_len;
    kvn = v[at];
    pk = &v[at + 4u];
    if (v[at + 3u] != URDOS_SEMS_POINT_LEN) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "Bit b8 is set to 0"; "Supported key types are: '82' (i.e. SCP02), '88' (i.e. SCP03)": SCP02
     * is DES, excluded, and '6A88' as Table 7-1's "Wrong SEMS command data"; "for SCP03: 16 bytes".
     */
    if ((kvn & 0x80u) != 0u || v[at + 1u] != KEY_TYPE_SCP03 || v[at + 2u] != URDOS_SEMS_AES_LEN) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 7.11.2: "The SD AID ... shall be the same as the Application AID ... of the most recently executed SEMS_INSTALL_FOR_INSTALL". */
    if (s->installed_len != ssd_len || memcmp(s->installed, ssd, ssd_len) != 0 || fs == NULL || !urdos_sd_by_aid(fs, ssd, ssd_len, &domain)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!urdos_sems_credentials_read(fs, &state, &associated, &c) || !urdos_sems_serial_number(fs, serial, sizeof(serial), &serial_len)) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* PK.SP.ENC.S4 and the semi-static pair (r, R) on the curve of SK.CASD.ECDSA. */
    curve = urdos_sems_curve(c.casd_curve);
    if (pk[0] != 0x04u || urdos_ecc_public_check(c.casd_curve, pk, URDOS_SEMS_POINT_LEN) != URDOS_KEY_USABLE) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 7-20 and 7-21 whole in the response before anything is drawn or written. */
    if (room < 6u + URDOS_SEMS_POINT_LEN + RGK_LEN + ssd_len + serial_len + 70u) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "The SEMS Application randomly generates a 16-byte key (RGK) and derives the three SCP keys" (Amd A clause 3.5.2). */
    sw = urdos_card_random(card, rgk, sizeof(rgk));
    if (sw == URDOS_SW_OK && !derive_keys(rgk, keys)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "A key pair (r, R) is generated"; K the 128 most significant bits of SHA-256 of the ECDH with PK.SP.ENC.S4; RGK AES-CBC, IV 0. */
    if (sw == URDOS_SW_OK &&
        (!urdos_rsp_one_time_key((urdos_rsp_curve)curve, urdos_isdr_blind, card, r, mine) ||
         !urdos_rsp_ecka((urdos_rsp_curve)curve, r, pk, URDOS_SEMS_POINT_LEN, urdos_isdr_blind, card, mine, shared) || !urdos_sems_kdf(shared, sizeof(shared), k))) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Table 7-20: Length of R, R, Length of the RGK (its own 16), Encrypted RGK, SD AID, SE SN, then the signature. */
    if (sw == URDOS_SW_OK) {
        out[n++] = URDOS_SEMS_POINT_LEN;
        memcpy(&out[n], mine, URDOS_SEMS_POINT_LEN);
        n += URDOS_SEMS_POINT_LEN;
        out[n++] = RGK_LEN;
        if (!urdos_aes_cbc(k, sizeof(k), false, rgk, RGK_LEN, &out[n])) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        }
        n += RGK_LEN;
        out[n++] = ssd_len;
        memcpy(&out[n], ssd, ssd_len);
        n += ssd_len;
        out[n++] = (uint8_t)serial_len;
        memcpy(&out[n], serial, serial_len);
        n += serial_len;
    }
    /*
     * "The signature is calculated on all previous fields including length value", ECDSA with SHA-256 over SK.CASD.ECDSA
     * (clause 4.8.2.1; pages 91 and 93 name SK.CASD.AUT, row A480 (6)); Table 7-21: '30' of 68, two '02' of 32.
     */
    if (sw == URDOS_SW_OK &&
        urdos_rsp_sign((urdos_rsp_curve)curve, c.casd_private, out, n, NULL, 0u, urdos_isdr_blind, card, rs) != URDOS_RSP_OK) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (sw == URDOS_SW_OK) {
        static const uint8_t HEAD[] = { 70u, 0x30u, 68u, 0x02u, 32u };

        memcpy(&out[n], HEAD, sizeof(HEAD));
        n += sizeof(HEAD);
        memcpy(&out[n], rs, 32u);
        n += 32u;
        out[n++] = 0x02u;
        out[n++] = 32u;
        memcpy(&out[n], &rs[32], 32u);
        n += 32u;
    }
    /*
     * "The SCP keys are loaded into the created SD; however, the key component values shall not be encrypted": last, once
     * the response is whole, so that no key set is written that no response carries.
     */
    if (sw == URDOS_SW_OK) {
        sw = keys_keep(card, fs, domain, kvn == 0u ? KVN_NEW_DEFAULT : kvn, (const uint8_t(*)[URDOS_SEMS_AES_LEN])keys);
    }
    /* CIC v2.1 clause 3.3.2 (page 30), the domain PERSONALIZED once its key set is complete. */
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_auto_personalize(card, true, domain);
    }
    if (sw == URDOS_SW_OK) {
        *out_len = n;
    }
    /* "the SEMS Application shall not keep RGK in memory once the SEMS_PULL_KEY has been processed". */
    urdos_wipe(rgk, sizeof(rgk));
    urdos_wipe(keys, sizeof(keys));
    urdos_wipe(r, sizeof(r));
    urdos_wipe(shared, sizeof(shared));
    urdos_wipe(k, sizeof(k));
    urdos_wipe(&c, sizeof(c));
    return sw;
}

/* The commands of core/src/sems_vio.c and core/src/sems_ccm.c, by their row of Table 7-2. */
static urdos_sems_command_fn *k41_command(urdos_sems_command row)
{
    switch (row) {
    case URDOS_SEMS_CMD_SELECT:
        return urdos_sems_cmd_select;
    case URDOS_SEMS_CMD_APDU:
        return urdos_sems_cmd_apdu;
    case URDOS_SEMS_CMD_BEGIN_PERSO:
        return urdos_sems_cmd_begin_perso;
    case URDOS_SEMS_CMD_END_PERSO:
        return urdos_sems_cmd_end_perso;
    case URDOS_SEMS_CMD_INSTALL_FOR_LOAD:
        return urdos_sems_cmd_install_for_load;
    case URDOS_SEMS_CMD_LOAD:
        return urdos_sems_cmd_load;
    case URDOS_SEMS_CMD_INSTALL_FOR_INSTALL:
        return urdos_sems_cmd_install_for_install;
    case URDOS_SEMS_CMD_DELETE:
        return urdos_sems_cmd_delete;
    /* core/src/sems_keys.c and core/src/sems_elf.c. */
    case URDOS_SEMS_CMD_BINDING_SE:
        return urdos_sems_cmd_binding_se;
    case URDOS_SEMS_CMD_KEY_ROTATION:
        return urdos_sems_cmd_key_rotation;
    case URDOS_SEMS_CMD_STORE_KEY:
        return urdos_sems_cmd_store_key;
    case URDOS_SEMS_CMD_PULL_KEY_GP:
        return urdos_sems_cmd_pull_key_gp;
    case URDOS_SEMS_CMD_BEGIN_MANAGE_ELF_UPGRADE:
        return urdos_sems_cmd_begin_elf_upgrade;
    case URDOS_SEMS_CMD_END_MANAGE_ELF_UPGRADE:
        return urdos_sems_cmd_end_elf_upgrade;
    default:
        return NULL;
    }
}

static urdos_sw run(urdos_card *card, urdos_sems_command row, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                    urdos_sw *target_sw)
{
    urdos_sems_command_fn *fn = k41_command(row);

    if (fn != NULL) {
        return fn(card, v, len, out, room, out_len, target_sw);
    }
    switch (row) {
    case URDOS_SEMS_CMD_GET_DATA:
        return get_data(card, v, len, out, room, out_len);
    case URDOS_SEMS_CMD_PULL_KEY:
        return pull_key(card, v, len, out, room, out_len);
    default:
        return URDOS_SEMS_SW_NOT_SUPPORTED;
    }
}

urdos_sw urdos_sems_execute(urdos_card *card, const uint8_t *tlv, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    urdos_sems_command row;
    uint32_t value = 0u;
    size_t head;
    bool continuing;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    if (len < 2u) {
        s->last = (uint8_t)URDOS_SEMS_CMD_COUNT;
        return URDOS_SW_INCORRECT_DATA;
    }
    head = urdos_bertlv_length_parse(&tlv[1], len - 1u, &value);
    if (head == 0u || 1u + head + value != len) {
        s->last = (uint8_t)URDOS_SEMS_CMD_COUNT;
        return URDOS_SW_INCORRECT_DATA;
    }
    row = urdos_sems_command_of(tlv[0]);
    /* Clause 7.16.2: only a SEMS_GET_DATA of length 0 goes on with what the one before it left. */
    continuing = row == URDOS_SEMS_CMD_GET_DATA && value == 0u;
    if (!continuing) {
        s->get_data_which = 0u;
        s->get_data_at = 0u;
    }
    /* Table 6-8: "'6F12' SEMS command not supported": a tag Table 7-2 lacks, or a command this card does not execute yet. */
    if (row == URDOS_SEMS_CMD_COUNT || !urdos_sems_command_built(row)) {
        s->last = (uint8_t)URDOS_SEMS_CMD_COUNT;
        return URDOS_SEMS_SW_NOT_SUPPORTED;
    }
    /* Clause 7.17.1: "All SEMS commands executed after the SEMS_BINDING_SE ... are rejected with SW '6985' unless the Serial Number ... matches". */
    if (s->bound_elsewhere) {
        s->last = (uint8_t)URDOS_SEMS_CMD_COUNT;
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 7.5.1: in a PERSO block whose Application is present, "the sequence of
     * commands up to the SEMS_END_PERSO command shall be parsed but not executed ...
     * '9000'". A SEMS_BEGIN_PERSO in it is still the nested one of clause 4.10.1 ('6985').
     */
    if (s->perso_skip && row != URDOS_SEMS_CMD_END_PERSO && row != URDOS_SEMS_CMD_BEGIN_PERSO) {
        return URDOS_SW_OK;
    }
    sw = run(card, row, &tlv[1u + head], value, out, room, out_len, target_sw);
    /*
     * The command that last succeeded, for SEMS_LOAD's "previous SEMS command shall be a successful ..."
     * (clause 7.8.2); a Target that refused makes the command one that did not succeed (clause 6.2.6.2).
     */
    s->last = (uint8_t)((sw == URDOS_SW_OK && (*target_sw == 0u || *target_sw == URDOS_SW_OK || *target_sw == URDOS_SEMS_SW_FORWARD))
                            ? row
                            : URDOS_SEMS_CMD_COUNT);
    return sw;
}
