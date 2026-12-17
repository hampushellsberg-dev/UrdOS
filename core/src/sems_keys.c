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
 * UrdOS: the SEMS commands of keys and binding (GP Amendment I v1.2, "Amd I", clauses 4.8.2.2,
 * 4.8.2.3, 4.12, 4.13, 7.12 to 7.14, 7.17 and 7.18, pages 54-55, 58 and 94-106; rows A452,
 * A453, A457, A458, A474, A475, A477 and A480): SEMS_BINDING_SE ('58'), SEMS_KEY_ROTATION
 * ('59'), SEMS_STORE_KEY ('5B') and SEMS_PULL_KEY_GP ('5D') with its form of length 0.
 *
 * The key sets go into the Security Domain the script installed as SEMS_PULL_KEY's do (core/src/sems_cmd.c pull_key): by
 * the card's key writer (core/src/sd_key.c urdos_sd_keyset_keep), "the key component values ... not ... encrypted"
 * (clause 4.8.2.1) and "shall not be encrypted" on the virtual I/O (clause 7.14.3). The points the pages leave open are
 * row A480's, each taken where the code meets it with its page (register page UX-44); what this card does not do is
 * register page UD-16.
 *
 * Two of row A480's points meet no code of this file. (7) Clause 6.2.1 (page 66) names "a secured SEMS command, defined
 * in Table 5-2"; Table 5-2 is the Signature Format and Table 5-3 the Secured SEMS Command Format (page 62), which
 * core/src/sems_script.c follows (UX-34). (8) Table 6-12 (page 72) runs '6999' and '6A82' into one row whose "actual SW is
 * implementation-specific": core/src/sems.c urdos_sems_select answers '6A82' when the SEMS Application is not on the card,
 * and no life cycle state of it rejects its selection.
 */
#include <string.h>

#include "casd.h"
#include "internal.h"
#include "sd_key.h"
#include "sems_card.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/crypto_ext.h"
#include "urdos/der_out.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/sems.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

#define AID_MIN 5u
#define AID_MAX 16u
/* Clause 7.17.2's serial number: CERT.CASD.ECDSA's '42' (1..16, Table 4-10) and its '93' (16). */
#define SERIAL_MAX (16u + URDOS_SEMS_SERIAL_LEN)
#define KEY_TYPE_DES 0x80u
#define KEY_TYPE_SCP02 0x82u
#define KEY_TYPE_AES 0x88u

/*
 * Row A480 (5): clause 7.14.4 diversifies with a "16-byte SE Serial Number" and clause 7.17.2 makes the serial number
 * "the concatenation of the CERT.CASD.ECDSA CA identifier ... with the CERT.CASD.ECDSA serial number": the 16 octets are
 * the last 16 of that concatenation, which is the '93' of 16 octets (Table 4-10).
 */
static bool serial16(urdos_card *card, uint8_t sn[URDOS_SEMS_SERIAL_LEN])
{
    uint8_t serial[SERIAL_MAX];
    size_t len = 0u;

    if (!urdos_sems_serial_number(urdos_sems_fs(card), serial, sizeof(serial), &len) || len < URDOS_SEMS_SERIAL_LEN) {
        return false;
    }
    memcpy(sn, &serial[len - URDOS_SEMS_SERIAL_LEN], URDOS_SEMS_SERIAL_LEN);
    return true;
}

/* An LV with a length of one octet at `at`, of `min` to `max` octets. */
static bool lv(const uint8_t *v, size_t len, size_t *at, uint8_t min, uint8_t max, const uint8_t **value, uint8_t *value_len)
{
    if (*at >= len || (size_t)v[*at] > len - *at - 1u || v[*at] < min || v[*at] > max) {
        return false;
    }
    *value_len = v[*at];
    *value = &v[*at + 1u];
    *at += 1u + v[*at];
    return true;
}

/* ---- SEMS_BINDING_SE (clauses 4.12, 7.17) ---- */

urdos_sw urdos_sems_cmd_binding_se(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    uint8_t serial[SERIAL_MAX];
    size_t serial_len = 0u;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Table 7-39: "Length of the Serial Number" (M), then the Serial Number (O) of that length; Table 7-1 '6A80'. */
    if (len < 1u || (size_t)v[0] != len - 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 7.17.2: the serial number is CERT.CASD.ECDSA's; without it the card has none to compare (Table 7-40 '6985'). */
    if (!urdos_sems_serial_number(urdos_sems_fs(card), serial, sizeof(serial), &serial_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 7.17.1: "All SEMS commands executed after the SEMS_BINDING_SE command within a SEMS script are rejected with
     * SW '6985' unless the Serial Number of the SE matches the value given". The Serial Number is Optional: a command
     * without one names no SE and binds nothing (UX-44). The flag lasts until the script ends (clause 4.6.2.1).
     */
    if (v[0] != 0u && ((size_t)v[0] != serial_len || !urdos_same_octets(&v[1], serial, serial_len))) {
        card->sems.bound_elsewhere = true;
    }
    return URDOS_SW_OK;
}

/* ---- SEMS_KEY_ROTATION (clauses 4.5.1, 4.13, 7.18) ---- */

/* A member of Table 7-41: its length octet, 0 (absent) or `size`, and its value. */
static bool member(const uint8_t *v, size_t len, size_t *at, uint8_t size, const uint8_t **value)
{
    if (*at >= len || (v[*at] != 0u && v[*at] != size) || (size_t)v[*at] > len - *at - 1u) {
        return false;
    }
    *value = v[*at] != 0u ? &v[*at + 1u] : NULL;
    *at += 1u + v[*at];
    return true;
}

urdos_sw urdos_sems_cmd_key_rotation(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len,
                                     urdos_sw *target_sw)
{
    urdos_fs *fs = urdos_sems_fs(card);
    urdos_sems_rights r;
    urdos_sems_credentials c;
    const uint8_t *enc = NULL;
    const uint8_t *enc_id = NULL;
    const uint8_t *aut = NULL;
    const uint8_t *ca_id = NULL;
    const uint8_t *key_id = NULL;
    uint8_t state = 0u;
    uint8_t associated = 0u;
    size_t at = 1u;
    urdos_sw sw;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /* Clause 7.18.2: "The CERT.SP.AUT, successfully verified by SEMS, shall contain tag '4C' with bit b2 set to 1"; Table 7-42. */
    urdos_sems_rights_of(card, &r);
    if ((urdos_sems_privileges(&r) & URDOS_SEMS_PRIV_CA_SEMS) == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 7-41: RFU, then SK.CA-SEMS.ENC (32), its identifier (24), PK.CA-SEMS.AUT (65), the CA-SEMS ID (16), the key ID (8). */
    if (len < 6u || !member(v, len, &at, URDOS_SEMS_SCALAR_LEN, &enc) || !member(v, len, &at, URDOS_SEMS_ENC_ID_LEN, &enc_id) ||
        !member(v, len, &at, URDOS_SEMS_POINT_LEN, &aut) || !member(v, len, &at, URDOS_SEMS_CA_ID_LEN, &ca_id) ||
        !member(v, len, &at, URDOS_SEMS_KEY_ID_LEN, &key_id) || at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "It shall be present if SK.CA-SEMS.ENC is present", and the CA-SEMS ID and key ID "if PK.CA-SEMS.AUT is present":
     * each identifier comes with its key and only with it, so a key and the identifier that names it change together.
     */
    if ((enc != NULL) != (enc_id != NULL) || (aut != NULL) != (ca_id != NULL) || (aut != NULL) != (key_id != NULL)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_sems_credentials_read(fs, &state, &associated, &c)) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * The new keys on the curves of the keys they replace (Table 7-41 carries no curve): a key that is not one of its
     * curve is "Wrong SEMS command data" (Table 7-1 '6A88').
     */
    if ((enc != NULL && urdos_ecc_private_check(c.enc_curve, enc, URDOS_SEMS_SCALAR_LEN) != URDOS_KEY_USABLE) ||
        (aut != NULL && (aut[0] != 0x04u || urdos_ecc_public_check(c.aut_curve, aut, URDOS_SEMS_POINT_LEN) != URDOS_KEY_USABLE))) {
        urdos_wipe(&c, sizeof(c));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (enc != NULL) {
        memcpy(c.enc_private, enc, URDOS_SEMS_SCALAR_LEN);
        memcpy(c.enc_id, enc_id, URDOS_SEMS_ENC_ID_LEN);
    }
    if (aut != NULL) {
        memcpy(c.aut_public, aut, URDOS_SEMS_POINT_LEN);
        memcpy(c.ca_id, ca_id, URDOS_SEMS_CA_ID_LEN);
        memcpy(c.key_id, key_id, URDOS_SEMS_KEY_ID_LEN);
    }
    /*
     * Row A458: "the old pair stays until the new is whole": the record is written whole in the command's transaction,
     * so a cut leaves the old credentials or the new, never a part. The running script goes on under its own keys K i.
     */
    sw = (enc != NULL || aut != NULL) ? urdos_sems_personalize(fs, &c) : URDOS_SW_OK;
    urdos_wipe(&c, sizeof(c));
    return sw == URDOS_SW_OK ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* ---- what SEMS_STORE_KEY and SEMS_PULL_KEY_GP ask of the domain (clauses 7.12.2, 7.14.2) ---- */

/* The domain of the SSD AID: the Application of the last SEMS_INSTALL_FOR_INSTALL (clause 7.11.2's rule, as SEMS_PULL_KEY's). */
static bool installed_domain(urdos_card *card, const uint8_t *ssd, uint8_t ssd_len, bool *platform, uint8_t *index)
{
    urdos_sems_ram *s = &card->sems;

    return s->installed_len == ssd_len && memcmp(s->installed, ssd, ssd_len) == 0 && urdos_sems_domain_find(card, ssd, ssd_len, platform, index);
}

/*
 * The parent SD of Table 7-32 and the ascendant SD of Table 7-23 name the domain the SSD is
 * associated with (GPCS v2.4 clause 7.2; on the platform the ISD-A); another AID is "Wrong SEMS
 * command data" (Table 7-1 '6A88'). Its KVN is read for its form: the keys travel in clear on the
 * virtual I/O (clauses 4.8.2.1 and 7.14.3), so no key of the parent's is used (register page UX-50).
 */
static bool parent_is(urdos_fs *fs, uint8_t index, const uint8_t *aid, uint8_t aid_len)
{
    urdos_sd sd;
    urdos_sd up;

    return urdos_sd_read(fs, index, &sd) && urdos_sd_read(fs, sd.associated, &up) && up.aid_len == aid_len && memcmp(up.aid, aid, aid_len) == 0;
}

/* ---- SEMS_STORE_KEY (clause 7.14) ---- */

/* Clause 7.14.4: a base key diversified with the 16-byte SE serial number, into `out` (16 octets, or the AES key's length). */
static bool diversify(uint8_t type, const uint8_t *key, uint8_t key_len, const uint8_t sn[URDOS_SEMS_SERIAL_LEN], uint8_t *out, uint8_t *out_len)
{
    if (type == KEY_TYPE_AES) {
        /* "KENCDiv = AES(KENC)[16-byte SE Serial Number]": one block under the key, ECB. */
        *out_len = URDOS_SEMS_AES_LEN;
        return urdos_aes_cbc(key, key_len, false, sn, URDOS_SEMS_AES_LEN, out);
    }
    /* "KENCDiv = DES3(KENC)[8 MSB byte SE SN] || DES3(KENC)[8 LSB byte SE SN]": two blocks, each under the bundle. */
    *out_len = URDOS_TDEA_KEY2;
    return urdos_tdea_block(key, key_len, false, sn, out) && urdos_tdea_block(key, key_len, false, &sn[URDOS_TDEA_BLOCK], &out[URDOS_TDEA_BLOCK]);
}

urdos_sw urdos_sems_cmd_store_key(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    const uint8_t *parent;
    const uint8_t *ssd;
    const uint8_t *data;
    uint8_t parent_len = 0u;
    uint8_t ssd_len = 0u;
    uint8_t data_len = 0u;
    uint8_t mode;
    uint8_t p1;
    uint8_t p2;
    uint8_t kvn;
    uint8_t type;
    uint8_t each;
    uint8_t sn[URDOS_SEMS_SERIAL_LEN];
    urdos_sd_key keys[URDOS_SD_KEYS];
    urdos_sd sd;
    urdos_fs *fs;
    bool platform = false;
    uint8_t index = 0u;
    size_t at = 2u;
    uint8_t k;
    urdos_sw sw = URDOS_SW_OK;

    (void)out;
    (void)room;
    *out_len = 0u;
    *target_sw = 0u;
    /*
     * Table 7-32: Logical Channel ID (RFU), the parent SD's KVN, its AID (5..16), Mode, the SSD AID (5..16), PUT KEY's P1
     * and P2, Lc and C-DATA: [KVN, Key type length, Key Type, length of Key Data Value, Key Data Value].
     */
    if (len < 2u || !lv(v, len, &at, AID_MIN, AID_MAX, &parent, &parent_len) || at >= len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    mode = v[at++];
    if (!lv(v, len, &at, AID_MIN, AID_MAX, &ssd, &ssd_len) || len - at < 3u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    p1 = v[at];
    p2 = v[at + 1u];
    at += 2u;
    if (!lv(v, len, &at, 4u, 255u, &data, &data_len) || at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* C-DATA: the KVN, a Key Type of one octet, the Key Data Value of three keys alike (enc || MAC || DEK). */
    kvn = data[0];
    type = data[2];
    if (data[1] != 1u || (size_t)data[3] != (size_t)data_len - 4u || data[3] % URDOS_SD_KEYS != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    each = (uint8_t)(data[3] / URDOS_SD_KEYS);
    /* "'01': Key set is defined in C-DATA; '02': ... diversified by SEMS Application": another is "Wrong SEMS command data". */
    if (mode != 0x01u && mode != 0x02u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * P1 "Bit b8 is set to 0"; P2 "Bit b8 shall be 1, meaning that multiple keys are provided", the first
     * Key Identifier '01' (the card's key sets are keys '01' to '03', urdos/sd.h). The key types: AES ('88',
     * 16, 24 or 32 octets each, as GPCS v2.4 Table 11-16 has them; Table 7-19's 16 is SEMS_PULL_KEY's, row
     * A480 (9)) and triple DES ('80', 16 or 24); '82' is SCP02's, excluded (A26, register page UD-16).
     */
    if ((p1 & 0x80u) != 0u || p2 != (uint8_t)(0x80u | 0x01u) || (type == KEY_TYPE_AES && each != 16u && each != 24u && each != 32u) ||
        (type == KEY_TYPE_DES && each != URDOS_TDEA_KEY2 && each != URDOS_TDEA_KEY3) || (type != KEY_TYPE_AES && type != KEY_TYPE_DES)) {
        /* Table 7-1: "Wrong SEMS command data" (its '6A80' is the command's length, which is whole here). */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * Clause 7.14.2 and Table 7-33: the most recent command a SEMS_INSTALL_FOR_INSTALL "having instantiated the SD
     * referenced", a SEMS_PULL_KEY targeting it, or a SEMS_STORE_KEY for it; "The SD to be personalized shall be defined
     * without the Authorized Management privilege".
     */
    if ((s->last != (uint8_t)URDOS_SEMS_CMD_INSTALL_FOR_INSTALL && s->last != (uint8_t)URDOS_SEMS_CMD_PULL_KEY &&
         s->last != (uint8_t)URDOS_SEMS_CMD_STORE_KEY) ||
        !installed_domain(card, ssd, ssd_len, &platform, &index) || (fs = urdos_domain_fs(card, platform)) == NULL || !urdos_sd_read(fs, index, &sd) ||
        urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!parent_is(fs, index, parent, parent_len)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * PUT KEY's P1 (GPCS v2.4 clause 11.8.2.2): '00' adds the key set of C-DATA's KVN, which must be new; another names a
     * key set of the SD to replace, Table 7-33 '6A88' "The referenced key set has not been personalized" when it has none,
     * and C-DATA's KVN is then the same (no key set moves to another version here). A version of a key set of the
     * card (urdos/sd.h) and, for triple DES, one urdos_sd_des_key_allowed names.
     */
    if (!urdos_sd_keyset_version(kvn) || kvn == URDOS_SD_DAP_VERSION || (p1 == 0x00u ? urdos_sd_keyset_present(fs, index, kvn) : kvn != p1)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (p1 != 0x00u && !urdos_sd_keyset_present(fs, index, p1)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (mode == 0x02u && !serial16(card, sn)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* The three keys made first, each one the card can hold (a triple DES bundle of keys apart, SP 800-67), then written. */
    memset(keys, 0, sizeof(keys));
    for (k = 0u; k < URDOS_SD_KEYS && sw == URDOS_SW_OK; k++) {
        keys[k].type = type;
        if (mode == 0x02u) {
            if (!diversify(type, &data[4u + k * each], each, sn, keys[k].data, &keys[k].len)) {
                sw = URDOS_SW_TECHNICAL_PROBLEM;
            }
        } else {
            keys[k].len = each;
            memcpy(keys[k].data, &data[4u + k * each], each);
        }
        if (sw == URDOS_SW_OK && type == KEY_TYPE_DES && !urdos_tdea_bundle_valid(keys[k].data, keys[k].len)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
    }
    for (k = 0u; k < URDOS_SD_KEYS && sw == URDOS_SW_OK; k++) {
        sw = urdos_sd_keyset_keep(card, fs, index, kvn, (uint8_t)(k + 1u), &keys[k], false);
    }
    urdos_wipe(keys, sizeof(keys));
    /*
     * CIC v2.1 clause 3.3.2 (page 30), "as soon as these minimum requirements are met, the Security Domain
     * is automatically transitioned to the PERSONALIZED state", in the command's transaction with the keys.
     */
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_auto_personalize(card, platform, index);
    }
    return sw;
}

/* ---- SEMS_PULL_KEY_GP (clauses 4.8.2.2, 4.8.2.3, 7.12, 7.13) ---- */

#define CONTROL_MORE 0x00u
#define CONTROL_LAST 0x01u
#define MODE_PULL 0x01u      /* "'01': Pull Model; i.e. scenario #1" */
#define MODE_AGREEMENT 0x03u /* "'03': Key agreement; i.e. scenario #3" */
#define USAGE_BASE_KEY 0x5Cu /* "1 secure based channel (not supported by mode 3)" */
#define USAGE_THREE_KEYS 0x10u /* "3 secure channel keys (not supported by mode 1)" */
#define TAG_A6 URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 6u)
#define TAG_PUBLIC_KEY URDOS_DER_TAG(0x60u, 0x49u) /* '7F49' */
/* Table 7-26: in '7F49' the RSA modulus is '81', its exponent '82'. */
#define TAG_MODULUS URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)
#define TAG_EXPONENT URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u)
#define RGK_LEN 16u
/* TS 102 226 v19 clause 10.3, "RSA key sizes less than 2048 bits shall not be used", and the card's most. */
#define RSA_LEN 256u
#define EXPONENT_MAX 3u /* Table 7-26 '82': "1 or 3" */
/* Table 7-25. */
#define SCENARIO_KEEP 0x01u
#define SCENARIO_RFU 0xF8u

typedef enum {
#define X(tag, name, least, most, mandatory) CRT_##name,
    URDOS_SEMS_GP_CRT_ROWS(X)
#undef X
    CRT_COUNT
} crt_member;

static const struct {
    urdos_der_tag tag;
    uint8_t least;
    uint8_t most;
    bool mandatory;
} CRT[CRT_COUNT] = {
#define X(tag, name, least, most, mandatory) { URDOS_DER_TAG((tag) & 0xE0u, (tag) & 0x1Fu), (least), (most), (mandatory) },
    URDOS_SEMS_GP_CRT_ROWS(X)
#undef X
};

typedef struct {
    const uint8_t *value[CRT_COUNT];
    uint8_t len[CRT_COUNT];
    const uint8_t *content; /* the content of 'A6' (Amd A Table 3-20's "Control Reference Information") */
    uint8_t content_len;
    const uint8_t *whole;   /* 'A6' whole */
    uint8_t whole_len;
} gp_crt;

/* 'A6' held to Table 7-24: each member once, of its lengths, the mandatory ones there; any other tag is refused. */
static bool crt_read(const urdos_der_item *a6, gp_crt *c)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status st;
    unsigned m;

    memset(c, 0, sizeof(*c));
    if (a6->length > 127u) {
        return false;
    }
    c->content = a6->value;
    c->content_len = (uint8_t)a6->length;
    c->whole = a6->whole;
    c->whole_len = (uint8_t)a6->whole_length;
    while ((st = urdos_der_in_next(a6->value, a6->length, &at, &item)) == URDOS_DER_IN_ITEM) {
        for (m = 0u; m < (unsigned)CRT_COUNT && CRT[m].tag != item.tag; m++) {
        }
        if (m == (unsigned)CRT_COUNT || c->value[m] != NULL || item.length < CRT[m].least || item.length > CRT[m].most) {
            return false;
        }
        c->value[m] = item.value;
        c->len[m] = (uint8_t)item.length;
    }
    if (st != URDOS_DER_IN_END) {
        return false;
    }
    for (m = 0u; m < (unsigned)CRT_COUNT; m++) {
        if (CRT[m].mandatory && c->value[m] == NULL) {
            return false;
        }
    }
    return true;
}

/* The one octet of a member, or `absent` without it. */
static uint8_t crt_octet(const gp_crt *c, crt_member m, uint8_t absent)
{
    return c->value[m] != NULL ? c->value[m][0] : absent;
}

/* A BER length (GPCS v2.4 clause 11.1.5, Amd A page 46: "shall be coded according to ASN.1 BER-TLV rules"). */
static size_t ber_length(uint8_t *out, size_t n)
{
    if (n < 0x80u) {
        out[0] = (uint8_t)n;
        return 1u;
    }
    if (n < 0x100u) {
        out[0] = 0x81u;
        out[1] = (uint8_t)n;
        return 2u;
    }
    out[0] = 0x82u;
    out[1] = (uint8_t)(n >> 8);
    out[2] = (uint8_t)n;
    return 3u;
}

/*
 * Scenario #1, the variant of clause 4.8.2.2 (Figure 4-9): an RGK of 16 octets, kept in the SD as the one secure channel
 * base key of Table 7-24 ('95' '5C'), RSAES-OAEP under PK.SP.ENC.S1 (GPCS v2.4 B.3.2.2: SHA-256, MGF1 SHA-256, an
 * empty label), and Amd A Table 3-20 signed with SK.CASD.AUT by RSASSA-PSS (GPCS v2.4 B.3.2.1: SHA-256, a salt of 32).
 * The response of Table 7-28 into s->gp: the signature with its length, and, the signature recovering no part of the
 * message, the whole of Table 3-20 as the Remainder Data.
 */
static urdos_sw scenario1(urdos_card *card, const gp_crt *c, const uint8_t *ssd, uint8_t ssd_len, urdos_fs *fs, uint8_t domain,
                          const uint8_t *n, const uint8_t *e, uint8_t e_len)
{
    urdos_sems_ram *s = &card->sems;
    urdos_sd_record r;
    urdos_rsa_crt_key key;
    urdos_sd_key sd_key;
    uint8_t rgk[RGK_LEN];
    uint8_t hash[URDOS_SHA256_LEN];
    uint8_t casd = 0u;
    uint8_t kvn = crt_octet(c, CRT_VERSION, 0x01u);
    uint8_t kid = crt_octet(c, CRT_ID, 0x01u);
    size_t rem_at = 3u + RSA_LEN + 3u;
    size_t m = rem_at;
    urdos_sw sw = URDOS_SW_OK;

    memset(&r, 0, sizeof(r));
    memset(&key, 0, sizeof(key));
    /*
     * Table 7-30, each '6A80': '95' other than '5C'; '96' other than '00' ("For mode 1, key access shall be '00'"); '84'
     * given; '91' other than 0 ("00 = Initial value of sequence counter for scenario #1"); a key type or length "not
     * consistent with the intended secure channel protocol": '80' of 16 octets, the RGK itself; '82', SCP02's, is
     * excluded (A26, UD-16). The key goes where the card keeps a triple DES key (urdos_sd_des_key_allowed): a version '01'
     * to '0F' ("'83' ... the default KVN is '01' for scenario #1"), keys '01' to '03' ("the default key identifier is '01'").
     */
    if (crt_octet(c, CRT_USAGE, 0u) != USAGE_BASE_KEY || crt_octet(c, CRT_ACCESS, 0u) != 0x00u || c->value[CRT_HOST_ID] != NULL ||
        crt_octet(c, CRT_TYPE, 0u) != KEY_TYPE_DES || crt_octet(c, CRT_LENGTH, 0u) != RGK_LEN || kvn < URDOS_SD_SCP80_FIRST ||
        kvn > URDOS_SD_SCP80_LAST || kid < 1u || kid > URDOS_SD_KEYS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (c->value[CRT_COUNTER] != NULL) {
        uint8_t k;

        for (k = 0u; k < c->len[CRT_COUNTER]; k++) {
            if (c->value[CRT_COUNTER][k] != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    /* "RSA Public key is incorrectly formatted" ('6A80'): a modulus of 2048 bits and an exponent the library takes. */
    if (urdos_rsa_public_check(n, RSA_LEN, e, e_len) != URDOS_KEY_USABLE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 7.12.2: "The CASD shall have been personalized with the SK.CASD.AUT"; Table 7-30 '6985' "Private key has not been personalized". */
    if (!urdos_casd_find(card, &casd) || !urdos_casd_rsa_private(&card->platform->fs, casd, URDOS_CASD_KID_AUT, &r, &key) ||
        2u * key.half != RSA_LEN) {
        urdos_wipe(&r, sizeof(r));
        urdos_wipe(&key, sizeof(key));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Amd A clause 3.5.2: "A 16-byte key shall be randomly generated (RGK)"; a bundle SP 800-67 allows (Key1 != Key2). */
    sw = urdos_card_random(card, rgk, sizeof(rgk));
    if (sw == URDOS_SW_OK && !urdos_tdea_bundle_valid(rgk, sizeof(rgk))) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Table 3-20: the AP Security Domain AID, the Control Reference Information ('A6''s content), the encrypted RGK. */
    if (sw == URDOS_SW_OK) {
        s->gp[m++] = ssd_len;
        memcpy(&s->gp[m], ssd, ssd_len);
        m += ssd_len;
        s->gp[m++] = c->content_len;
        memcpy(&s->gp[m], c->content, c->content_len);
        m += c->content_len;
        m += ber_length(&s->gp[m], RSA_LEN);
        if (!urdos_rsa_encrypt(n, RSA_LEN, e, e_len, URDOS_DIGEST_SHA256, urdos_isdr_blind, card, rgk, RGK_LEN, &s->gp[m])) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        }
        m += RSA_LEN;
    }
    if (sw == URDOS_SW_OK && (!urdos_sha256(&s->gp[rem_at], m - rem_at, hash) ||
                              !urdos_rsa_sign(URDOS_RSA_SCHEME_2, &key, urdos_isdr_blind, card, hash, sizeof(hash), &s->gp[3], RSA_LEN))) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (sw == URDOS_SW_OK) {
        /* Table 7-28: "'82 01 00' for a 2048 RSA key", then the Remainder Data's length in front of it. */
        (void)ber_length(&s->gp[0], RSA_LEN);
        /* The Remainder Data holds the enciphered RGK of 256 octets: its length is three octets too. */
        (void)ber_length(&s->gp[3u + RSA_LEN], m - rem_at);
        s->gp_len = (uint16_t)m;
        /*
         * Amd A clause 3.5.2's key into the SD, last: "If the indicated key set already exists, then it shall be replaced"
         * (page 95), with the sequence counter "initialized to 0 for mode 1" (a key set made anew).
         */
        if (urdos_sd_keyset_present(fs, domain, kvn) && !urdos_sd_keyset_clear(fs, domain, kvn)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    if (sw == URDOS_SW_OK) {
        memset(&sd_key, 0, sizeof(sd_key));
        sd_key.type = KEY_TYPE_DES;
        sd_key.len = RGK_LEN;
        memcpy(sd_key.data, rgk, RGK_LEN);
        sw = urdos_sd_keyset_keep(card, fs, domain, kvn, kid, &sd_key, false);
        urdos_wipe(&sd_key, sizeof(sd_key));
    }
    /* Clause 4.8.2.1's rule for SEMS_PULL_KEY holds here as well: no RGK kept once the command is processed. */
    urdos_wipe(rgk, sizeof(rgk));
    urdos_wipe(&r, sizeof(r));
    urdos_wipe(&key, sizeof(key));
    return sw;
}

/*
 * Scenario #3 of Amd A (clause 4.8.2.3, Figure 4-10) by the CASD's key agreement (core/src/casd.c): the response of Table
 * 7-29, '85' DR when b2 asks for it and '86' the receipt, into s->gp.
 */
static urdos_sw scenario3(urdos_card *card, const gp_crt *c, const uint8_t *point, size_t point_len, urdos_fs *fs, bool platform, uint8_t domain)
{
    urdos_sems_ram *s = &card->sems;
    urdos_casd_kat kat;
    urdos_casd_target t;
    uint8_t casd = 0u;
    uint8_t cap[2];
    uint8_t parameters;
    urdos_sw sw;

    /*
     * Table 7-30: "If mode 3, bit b1 of byte 2 is set to 0" ('6A80'; row A480 (4): b1 = 1 is what this mode takes, and a
     * key set of the version given is then replaced, page 95); '95' other than '10' ("not supported by mode 3"). The rest
     * of 'A6' is Amd A Table 3-17's, read by the CASD's own reader: an AES key set of '83' with '91' of its protocol's
     * length (the CASD makes no triple DES key set by scenario #3: UD-16).
     */
    if (c->len[CRT_MODE] != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    parameters = c->value[CRT_MODE][1];
    if ((parameters & SCENARIO_KEEP) == 0u || (parameters & SCENARIO_RFU) != 0u || crt_octet(c, CRT_USAGE, 0u) != USAGE_THREE_KEYS ||
        urdos_casd_kat_read(c->whole, c->whole_len, &kat) != URDOS_SW_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 7-27: '04' || X || Y. */
    if (point_len != URDOS_SEMS_POINT_LEN || point[0] != 0x04u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 7.12.2: "personalized with the SK.CASD.ECKA" (the CASD's capability of scenario #3 on a 256-bit curve). */
    if (!urdos_casd_find(card, &casd)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    urdos_casd_capability(&card->platform->fs, casd, cap);
    if ((cap[0] & URDOS_CASD_B1_SCENARIO3_ECC256) == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(&t, 0, sizeof(t));
    t.card = card;
    t.fs = fs;
    t.domain = domain;
    t.platform = platform;
    t.out = s->gp;
    t.room = sizeof(s->gp);
    sw = urdos_casd_key_agreement(&t, &kat, point, point_len);
    if (sw == URDOS_SW_OK) {
        s->gp_len = (uint16_t)t.out_len;
    }
    urdos_wipe(&kat, sizeof(kat));
    return sw;
}

/* The data of Table 7-23 gathered in s->gp, from the KVN of the ascendant SD on, executed. */
static urdos_sw pull_key_gp(urdos_card *card)
{
    urdos_sems_ram *s = &card->sems;
    uint8_t n[RSA_LEN];
    uint8_t e[EXPONENT_MAX];
    uint8_t e_len = 0u;
    uint8_t ssd[AID_MAX];
    uint8_t ssd_len;
    uint8_t point[URDOS_SEMS_POINT_LEN];
    size_t point_len = 0u;
    uint8_t mode;
    gp_crt c;
    urdos_der_item a6;
    urdos_der_item pk;
    const uint8_t *asd;
    const uint8_t *ssd_at;
    uint8_t asd_len = 0u;
    urdos_fs *fs;
    bool platform = false;
    uint8_t domain = 0u;
    size_t at = 1u;
    urdos_sw sw;

    /* Table 7-23 after Command Control: KVN of the ascendant SD, its AID (5..16), the SSD AID (5..16), 'A6', '7F49'. */
    if (s->gp_len < 1u || !lv(s->gp, s->gp_len, &at, AID_MIN, AID_MAX, &asd, &asd_len) || !lv(s->gp, s->gp_len, &at, AID_MIN, AID_MAX, &ssd_at, &ssd_len) ||
        urdos_der_in_next(s->gp, s->gp_len, &at, &a6) != URDOS_DER_IN_ITEM || a6.tag != TAG_A6 ||
        urdos_der_in_next(s->gp, s->gp_len, &at, &pk) != URDOS_DER_IN_ITEM || pk.tag != TAG_PUBLIC_KEY || at != s->gp_len || !crt_read(&a6, &c)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* '90' byte 1: '01' or '03'; byte 2 "present only if byte 1 = '03'". */
    mode = c.value[CRT_MODE][0];
    if ((mode != MODE_PULL && mode != MODE_AGREEMENT) || (mode == MODE_PULL && c.len[CRT_MODE] != 1u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(ssd, ssd_at, ssd_len);
    if (mode == MODE_PULL) {
        /* Table 7-26: '82' the exponent (1 or 3 octets), '81' the modulus, nothing else, each once. */
        urdos_der_item item;
        size_t in = 0u;
        bool have_n = false;
        urdos_der_in_status st;

        while ((st = urdos_der_in_next(pk.value, pk.length, &in, &item)) == URDOS_DER_IN_ITEM) {
            if (item.tag == TAG_MODULUS && !have_n && item.length == RSA_LEN) {
                memcpy(n, item.value, RSA_LEN);
                have_n = true;
            } else if (item.tag == TAG_EXPONENT && e_len == 0u && (item.length == 1u || item.length == EXPONENT_MAX)) {
                e_len = (uint8_t)item.length;
                memcpy(e, item.value, item.length);
            } else {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        if (st != URDOS_DER_IN_END || !have_n || e_len == 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
    } else {
        point_len = pk.length;
        if (point_len > sizeof(point)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(point, pk.value, point_len);
    }
    /*
     * The SSD "into which the key set is populated": the Application of the last SEMS_INSTALL_FOR_INSTALL, as SEMS_PULL_KEY's
     * (clause 7.11.2); the KVN and AID of the ascendant SD are read for their form (the keys go in clear, as clause 4.8.2.1).
     */
    if (!installed_domain(card, ssd, ssd_len, &platform, &domain) || (fs = urdos_domain_fs(card, platform)) == NULL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!parent_is(fs, domain, asd, asd_len)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* The data is read: what follows goes into s->gp as the response. */
    {
        /* 'A6' is still in s->gp; keep it where the response does not reach before it is used. */
        uint8_t crt[2u + 127u];
        size_t off_content = (size_t)(c.content - c.whole);

        memcpy(crt, c.whole, c.whole_len);
        c.whole = crt;
        c.content = &crt[off_content];
        {
            unsigned m;

            for (m = 0u; m < (unsigned)CRT_COUNT; m++) {
                if (c.value[m] != NULL) {
                    c.value[m] = &crt[(size_t)(c.value[m] - a6.whole)];
                }
            }
        }
        s->gp_len = 0u;
        sw = mode == MODE_PULL ? scenario1(card, &c, ssd, ssd_len, fs, domain, n, e, e_len) : scenario3(card, &c, point, point_len, fs, platform, domain);
        urdos_wipe(crt, sizeof(crt));
    }
    /* CIC v2.1 clause 3.3.2, as SEMS_STORE_KEY (a key set of scenario #1, one key, completes none). */
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_auto_personalize(card, platform, domain);
    }
    return sw;
}

/* Clause 7.13.4: "The command returns at maximum the next 245 bytes. It may return 0 bytes if there is no remaining byte." */
static urdos_sw gp_send(urdos_card *card, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sems_ram *s = &card->sems;
    size_t n = (size_t)(s->gp_len - s->gp_at);

    n = n > URDOS_SEMS_GET_DATA_CHUNK ? URDOS_SEMS_GET_DATA_CHUNK : n;
    if (n > room) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(out, &s->gp[s->gp_at], n);
    s->gp_at = (uint16_t)(s->gp_at + n);
    *out_len = n;
    return URDOS_SW_OK;
}

static void gp_drop(urdos_sems_ram *s)
{
    s->gp_state = (uint8_t)URDOS_SEMS_GP_NONE;
    s->gp_len = 0u;
    s->gp_at = 0u;
    urdos_wipe(s->gp, sizeof(s->gp));
}

urdos_sw urdos_sems_cmd_pull_key_gp(urdos_card *card, const uint8_t *v, size_t len, uint8_t *out, size_t room, size_t *out_len, urdos_sw *target_sw)
{
    urdos_sems_ram *s = &card->sems;
    bool gathering = s->gp_state == (uint8_t)URDOS_SEMS_GP_GATHERING && s->last == (uint8_t)URDOS_SEMS_CMD_PULL_KEY_GP;
    urdos_sw sw;

    *out_len = 0u;
    *target_sw = 0u;
    if (len == 0u) {
        /* Clause 7.13.2: "The previous SEMS command shall be a successfully executed SEMS_PULL_KEY_GP"; Table 7-31 '6985'. */
        if (s->last != (uint8_t)URDOS_SEMS_CMD_PULL_KEY_GP || s->gp_state != (uint8_t)URDOS_SEMS_GP_ANSWERING) {
            gp_drop(s);
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        return gp_send(card, out, room, out_len);
    }
    /* Table 7-23: Logical Channel ID (RFU), Command Control '00' MORE or '01' LAST, then the data. */
    if (len < 3u || (v[1] != CONTROL_MORE && v[1] != CONTROL_LAST)) {
        gp_drop(s);
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!gathering) {
        /* Table 7-30 '6985': "Previous command is neither SEMS_PULL_KEY_GP nor SEMS_PULL_KEY nor SEMS_INSTALL_FOR_INSTALL". */
        if (s->last != (uint8_t)URDOS_SEMS_CMD_PULL_KEY_GP && s->last != (uint8_t)URDOS_SEMS_CMD_PULL_KEY &&
            s->last != (uint8_t)URDOS_SEMS_CMD_INSTALL_FOR_INSTALL) {
            gp_drop(s);
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        gp_drop(s);
    }
    if (len - 2u > sizeof(s->gp) - s->gp_len) {
        gp_drop(s);
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(&s->gp[s->gp_len], &v[2], len - 2u);
    s->gp_len = (uint16_t)(s->gp_len + len - 2u);
    if (v[1] == CONTROL_MORE) {
        s->gp_state = (uint8_t)URDOS_SEMS_GP_GATHERING;
        return URDOS_SW_OK;
    }
    s->gp_state = (uint8_t)URDOS_SEMS_GP_NONE;
    sw = pull_key_gp(card);
    if (sw != URDOS_SW_OK) {
        gp_drop(s);
        return sw;
    }
    s->gp_state = (uint8_t)URDOS_SEMS_GP_ANSWERING;
    s->gp_at = 0u;
    return gp_send(card, out, room, out_len);
}
