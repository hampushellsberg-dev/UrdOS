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
 * UrdOS: the USAT Interpreter's plug-ins P7, FP, AD and CP (3GPP TS 31.113 v8.0.0
 * clauses 9.1.2, 9.1.4.1, Annex D, Annex E.1 and E.3; core/include/urdos/usat_plugin.h).
 *
 * A plug-in is started by Execute Native Command (clause 8.8) and runs as a conversation with the user: each turn of the
 * machine (core/src/usat_machine.c) is one step of Figures D.1 to D.7 and E.1, and a step that asks the user issues one
 * DISPLAY TEXT or GET INPUT and waits for its TERMINAL RESPONSE. Its arguments are rendered once at the start, so that the
 * text the user is shown is the text that is signed. The machine's turns run after the command's commit: every write of
 * the plug-ins' store and every random draw is made in a transaction of the card's own (urdos_card_own_begin).
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/crypto.h"
#include "urdos/ctlv.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_plugin.h"
#include "urdos/wipe.h"

#define UI (card->ota.ui)
#define ARGS (card->ota_octets.ui->ui_plugin_args)

/* TS 101 220 v19 Table 7.23 and TS 102 223 v18.3 clauses 8.6, 8.7, 9.4: the commands a plug-in issues. */
#define CR 0x80u
#define TAG_TEXT_STRING 0x0Du
#define TAG_RESPONSE_LENGTH 0x11u
#define CMD_DISPLAY_TEXT 0x21u
#define CMD_GET_INPUT 0x23u
#define DEVICE_DISPLAY 0x02u
/* DISPLAY TEXT: bit 1 high priority, bit 8 wait for user to clear message (the prompt table's "DISPLAY TEXT (high priority, wait
 * for user to clear message)"). */
#define SHOW_QUALIFIER 0x81u
/* GET INPUT: bit 1 0 digits only, bit 2 0 SMS default alphabet, bit 3 1 "user input shall not be revealed in any way", bit 4 0
 * unpacked, bit 8 0 no help (D.1.1.1: "b3 of the command qualifier of the GET INPUT command shall be set to 1"). */
#define ASK_QUALIFIER 0x04u
/* TS 102 223 v18.3 clause 8.15: the Data coding scheme of an entry the plug-in reads, unpacked SMS default. */
#define DCS_UNPACKED 0x04u
/* D.1.1: "any button resulting in a Terminal Response with a general result range '00 0F'" confirms; any other cancels. */
#define GR_CONFIRM_LAST 0x0Fu
#define TEXT_MAX 200u
/* An entry that is no PIN (another coding, too long): it never matches. */
#define ENTRY_NONE 0xFFu

/* ---- tables -------------------------------------------------------------------------------------------------------- */

static const struct {
    uint16_t nci;
    uint8_t end;
    uint8_t status;
    const char *output;
} end_rows[] = {
#define URDOS_UI_END_ROW(nci, end, status, output) { nci, end, status, output },
    URDOS_UI_PLUGIN_END_TABLE(URDOS_UI_END_ROW)
#undef URDOS_UI_END_ROW
};

bool urdos_ui_plugin_end_of(uint16_t nci, urdos_ui_plugin_end end, uint8_t *status, const char **output)
{
    size_t i;

    for (i = 0u; i < sizeof(end_rows) / sizeof(end_rows[0]); i++) {
        if (end_rows[i].nci == nci && end_rows[i].end == (uint8_t)end) {
            *status = end_rows[i].status;
            *output = end_rows[i].output;
            return true;
        }
    }
    return false;
}

static const struct {
    uint8_t type;
    bool p7;
    bool fp;
    bool ad;
    bool cp;
} key_id_rows[] = {
#define URDOS_UI_KEY_ID_ROW(type, name, p7, fp, ad, cp) { type, p7, fp, ad, cp },
    URDOS_UI_KEY_ID_TABLE(URDOS_UI_KEY_ID_ROW)
#undef URDOS_UI_KEY_ID_ROW
};

bool urdos_ui_key_id_takes(uint16_t nci, uint8_t type)
{
    size_t i;

    for (i = 0u; i < sizeof(key_id_rows) / sizeof(key_id_rows[0]); i++) {
        if (key_id_rows[i].type == type) {
            switch (nci) {
            case URDOS_UI_NCI_P7:
                return key_id_rows[i].p7;
            case URDOS_UI_NCI_FP:
                return key_id_rows[i].fp;
            case URDOS_UI_NCI_AD:
                return key_id_rows[i].ad;
            case URDOS_UI_NCI_CP:
                return key_id_rows[i].cp;
            default:
                return false;
            }
        }
    }
    return false;
}

static const struct {
    uint8_t bit;
    bool p7;
    bool fp;
} option_rows[] = {
#define URDOS_UI_OPTION_ROW(bit, name, p7, fp) { bit, p7, fp },
    URDOS_UI_OPTION_TABLE(URDOS_UI_OPTION_ROW)
#undef URDOS_UI_OPTION_ROW
};

uint8_t urdos_ui_options_of(uint16_t nci)
{
    uint8_t bits = 0u;
    size_t i;

    for (i = 0u; i < sizeof(option_rows) / sizeof(option_rows[0]); i++) {
        if ((nci == URDOS_UI_NCI_P7 && option_rows[i].p7) || (nci == URDOS_UI_NCI_FP && option_rows[i].fp)) {
            bits = (uint8_t)(bits | option_rows[i].bit);
        }
    }
    return bits;
}

static const struct {
    uint8_t number;
    const char *text;
    uint8_t kind;
} prompt_rows[] = {
#define URDOS_UI_PROMPT_ROW(number, text, kind) { number, text, kind },
    URDOS_UI_PROMPT_TABLE(URDOS_UI_PROMPT_ROW)
#undef URDOS_UI_PROMPT_ROW
};

bool urdos_ui_prompt_of(uint8_t number, const char **text, urdos_ui_prompt_kind *kind)
{
    size_t i;

    for (i = 0u; i < sizeof(prompt_rows) / sizeof(prompt_rows[0]); i++) {
        if (prompt_rows[i].number == number) {
            *text = prompt_rows[i].text;
            *kind = (urdos_ui_prompt_kind)prompt_rows[i].kind;
            return true;
        }
    }
    return false;
}

/* D.1.2.1's 91-byte buffer as the annex writes it, 'xx' as '00'. */
static const uint8_t p7_buffer[URDOS_UI_P7_ATTRIBUTES] = {
    0x31u, 0x59u,
    0x30u, 0x18u, 0x06u, 0x09u, 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x03u,
    0x31u, 0x0Bu, 0x06u, 0x09u, 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x01u,
    0x30u, 0x18u, 0x06u, 0x0Au, 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x19u, 0x03u,
    0x31u, 0x0Au, 0x04u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x30u, 0x23u, 0x06u, 0x09u, 0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x04u,
    0x31u, 0x16u, 0x04u, 0x14u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

void urdos_ui_p7_attributes(const uint8_t nonce[URDOS_UI_P7_NONCE], const uint8_t digest[20], uint8_t out[URDOS_UI_P7_ATTRIBUTES])
{
    memcpy(out, p7_buffer, sizeof(p7_buffer));
    memcpy(&out[URDOS_UI_P7_NONCE_AT], nonce, URDOS_UI_P7_NONCE);
    memcpy(&out[URDOS_UI_P7_DIGEST_AT], digest, 20u);
}

/* ---- the store -------------------------------------------------------------------------------------------- */

#define FID URDOS_PLATFORM_FILE_UI_PLUGINS
#define HEAD_VERSION 0x01u
#define PRESENT 0x01u
#define PIN_HAS_PUK 0x01u
#define PIN_TERMINATED 0x02u
#define SETTINGS_AUTHORISATION 0x01u
/* The offsets in a PIN record and a key record (urdos/usat_plugin.h). */
#define PIN_AT(slot) ((uint32_t)URDOS_UI_PLUGIN_HEAD + (uint32_t)(slot) * URDOS_UI_PIN_RECORD)
#define PIN_TRIES_LEFT 12u
#define PIN_PUK_TRIES_LEFT 23u
#define KEY_AT(slot) ((uint32_t)URDOS_UI_PLUGIN_HEAD + URDOS_UI_PLUGIN_PINS * URDOS_UI_PIN_RECORD + (uint32_t)(slot) * URDOS_UI_KEY_RECORD)
#define KEY_HEAD 235u

static bool file_ready(urdos_card *card)
{
    uint32_t size = 0u;

    if (card->platform == NULL) {
        return false;
    }
    if (urdos_platform_file_size(card->platform, FID, &size) && size == URDOS_UI_PLUGIN_FILE_OCTETS) {
        return true;
    }
    return urdos_platform_file_resize(card->platform, FID, URDOS_UI_PLUGIN_FILE_OCTETS) == URDOS_PLATFORM_OK;
}

static bool file_read(urdos_card *card, uint32_t at, uint8_t *out, size_t len)
{
    return card->platform != NULL && urdos_platform_file_read(card->platform, FID, at, out, len);
}

static urdos_ui_plugin_store file_write(urdos_card *card, uint32_t at, const uint8_t *data, size_t len)
{
    if (!file_ready(card)) {
        return URDOS_UI_PLUGIN_STORE_FAILED;
    }
    return urdos_platform_file_write(card->platform, FID, at, data, len) == URDOS_PLATFORM_OK ? URDOS_UI_PLUGIN_STORE_OK
                                                                                               : URDOS_UI_PLUGIN_STORE_FAILED;
}

bool urdos_ui_plugin_settings_get(urdos_card *card, urdos_ui_plugin_settings *settings)
{
    uint8_t head[URDOS_UI_PLUGIN_HEAD];

    /* Not personalised: lengths 4 to 8, the authorisation request on, 16 octets shown (D.4.1 item 4's default). */
    settings->pin_min = URDOS_UI_PIN_MIN;
    settings->pin_max = URDOS_UI_PIN_MAX;
    settings->authorisation = true;
    settings->authorisation_octets = 16u;
    if (!file_read(card, 0u, head, sizeof(head)) || head[0] != HEAD_VERSION) {
        return false;
    }
    settings->pin_min = head[1];
    settings->pin_max = head[2];
    settings->authorisation = (head[3] & SETTINGS_AUTHORISATION) != 0u;
    settings->authorisation_octets = head[4];
    return true;
}

urdos_ui_plugin_store urdos_ui_plugin_settings_put(urdos_card *card, const urdos_ui_plugin_settings *settings)
{
    uint8_t head[URDOS_UI_PLUGIN_HEAD];
    uint8_t n = settings->authorisation_octets;

    if (settings->pin_min < URDOS_UI_PIN_MIN || settings->pin_max > URDOS_UI_PIN_MAX || settings->pin_min > settings->pin_max
        || (n != 4u && n != 8u && n != 12u && n != 16u)) {
        return URDOS_UI_PLUGIN_STORE_BAD;
    }
    memset(head, 0xFF, sizeof(head));
    head[0] = HEAD_VERSION;
    head[1] = settings->pin_min;
    head[2] = settings->pin_max;
    head[3] = settings->authorisation ? SETTINGS_AUTHORISATION : 0x00u;
    head[4] = n;
    return file_write(card, 0u, head, sizeof(head));
}

static bool digits(const uint8_t *v, uint8_t len)
{
    uint8_t i;

    for (i = 0u; i < len; i++) {
        if (v[i] < 0x30u || v[i] > 0x39u) {
            return false;
        }
    }
    return true;
}

bool urdos_ui_plugin_pin_get(urdos_card *card, uint8_t slot, urdos_ui_plugin_pin *pin)
{
    uint8_t r[URDOS_UI_PIN_RECORD];

    memset(pin, 0, sizeof(*pin));
    if (slot >= URDOS_UI_PLUGIN_PINS || !file_read(card, PIN_AT(slot), r, sizeof(r)) || r[0] != PRESENT || r[2] > URDOS_UI_PIN_MAX
        || r[13] > URDOS_UI_PIN_MAX) {
        urdos_wipe(r, sizeof(r));
        return false;
    }
    pin->has_puk = (r[1] & PIN_HAS_PUK) != 0u;
    pin->terminated = (r[1] & PIN_TERMINATED) != 0u;
    pin->len = r[2];
    memcpy(pin->value, &r[3], URDOS_UI_PIN_MAX);
    pin->tries = r[11];
    pin->tries_left = r[PIN_TRIES_LEFT];
    pin->puk_len = r[13];
    memcpy(pin->puk, &r[14], URDOS_UI_PIN_MAX);
    pin->puk_tries = r[22];
    pin->puk_tries_left = r[PIN_PUK_TRIES_LEFT];
    urdos_wipe(r, sizeof(r));
    return true;
}

urdos_ui_plugin_store urdos_ui_plugin_pin_put(urdos_card *card, uint8_t slot, const urdos_ui_plugin_pin *pin)
{
    uint8_t r[URDOS_UI_PIN_RECORD];
    urdos_ui_plugin_store s;

    if (slot >= URDOS_UI_PLUGIN_PINS || pin->len < URDOS_UI_PIN_MIN || pin->len > URDOS_UI_PIN_MAX || !digits(pin->value, pin->len)
        || pin->tries == 0u || pin->tries > 15u || pin->tries_left > pin->tries
        || (pin->has_puk && (pin->puk_len < URDOS_UI_PIN_MIN || pin->puk_len > URDOS_UI_PIN_MAX || !digits(pin->puk, pin->puk_len)
                             || pin->puk_tries == 0u || pin->puk_tries > 15u || pin->puk_tries_left > pin->puk_tries))) {
        return URDOS_UI_PLUGIN_STORE_BAD;
    }
    memset(r, 0xFF, sizeof(r));
    r[0] = PRESENT;
    r[1] = (uint8_t)((pin->has_puk ? PIN_HAS_PUK : 0u) | (pin->terminated ? PIN_TERMINATED : 0u));
    r[2] = pin->len;
    memcpy(&r[3], pin->value, pin->len);
    r[11] = pin->tries;
    r[PIN_TRIES_LEFT] = pin->tries_left;
    r[13] = pin->has_puk ? pin->puk_len : 0u;
    if (pin->has_puk) {
        memcpy(&r[14], pin->puk, pin->puk_len);
    }
    r[22] = pin->has_puk ? pin->puk_tries : 0u;
    r[PIN_PUK_TRIES_LEFT] = pin->has_puk ? pin->puk_tries_left : 0u;
    s = file_write(card, PIN_AT(slot), r, sizeof(r));
    urdos_wipe(r, sizeof(r));
    return s;
}

bool urdos_ui_plugin_key_get(urdos_card *card, uint8_t slot, urdos_ui_plugin_key *key)
{
    uint8_t r[KEY_HEAD];

    memset(key, 0, sizeof(*key));
    if (slot >= URDOS_UI_PLUGIN_KEYS || !file_read(card, KEY_AT(slot), r, sizeof(r)) || r[0] != PRESENT
        || r[4] < URDOS_RSA_MODULUS_MIN / 2u || r[4] > URDOS_RSA_MODULUS_MAX / 2u || r[25] > URDOS_UI_KEY_CA_HASHES
        || r[106] > URDOS_UI_KEY_URLS_OCTETS) {
        return false;
    }
    key->index = r[1];
    key->usage = r[2];
    key->pin = r[3];
    key->half = r[4];
    memcpy(key->key_hash, &r[5], URDOS_UI_KEY_HASH);
    key->ca_count = r[25];
    memcpy(key->ca_hashes, &r[26], sizeof(key->ca_hashes));
    key->urls_len = r[106];
    memcpy(key->urls, &r[107], URDOS_UI_KEY_URLS_OCTETS);
    return true;
}

/* The URL list: each its length and its octets, the lengths adding up. */
static bool urls_sound(const uint8_t *urls, uint8_t len)
{
    uint16_t at = 0u;

    while (at < len) {
        if ((uint32_t)at + 1u + urls[at] > len) {
            return false;
        }
        at = (uint16_t)(at + 1u + urls[at]);
    }
    return true;
}

urdos_ui_plugin_store urdos_ui_plugin_key_put(urdos_card *card, uint8_t slot, const urdos_ui_plugin_key *key, const uint8_t *crt)
{
    uint8_t r[KEY_HEAD];
    size_t h = key->half;
    urdos_ui_plugin_store s;
    urdos_key_check whole;

    /* Clause 9.1.1.3: AD's decryption is not given a signing key (a key for both would make AD a signature oracle). */
    if (slot >= URDOS_UI_PLUGIN_KEYS || crt == NULL || h < URDOS_RSA_MODULUS_MIN / 2u || h > URDOS_RSA_MODULUS_MAX / 2u
        || key->usage == 0u || (key->usage & (uint8_t)~(URDOS_UI_KEY_USE_P7 | URDOS_UI_KEY_USE_FP | URDOS_UI_KEY_USE_AD)) != 0u
        || ((key->usage & URDOS_UI_KEY_USE_AD) != 0u && (key->usage & (URDOS_UI_KEY_USE_P7 | URDOS_UI_KEY_USE_FP)) != 0u)
        || (key->pin != URDOS_UI_PLUGIN_NO_PIN && key->pin >= URDOS_UI_PLUGIN_PINS) || key->ca_count > URDOS_UI_KEY_CA_HASHES
        || key->urls_len > URDOS_UI_KEY_URLS_OCTETS || !urls_sound(key->urls, key->urls_len)) {
        return URDOS_UI_PLUGIN_STORE_BAD;
    }
    /*
     * The key whole, its exponent short: a component changed inside its range would give p away at use. The
     * check needs the crypto arena: "not looked at" is no statement about the key (STORE_FAILED, as a platform that refused).
     */
    whole = urdos_rsa_crt_check(crt, &crt[h], &crt[2u * h], &crt[3u * h], &crt[4u * h], h);
    if (whole != URDOS_KEY_USABLE) {
        return (whole == URDOS_KEY_NOT_CHECKED) ? URDOS_UI_PLUGIN_STORE_FAILED : URDOS_UI_PLUGIN_STORE_BAD;
    }
    memset(r, 0xFF, sizeof(r));
    r[0] = PRESENT;
    r[1] = key->index;
    r[2] = key->usage;
    r[3] = key->pin;
    r[4] = key->half;
    memcpy(&r[5], key->key_hash, URDOS_UI_KEY_HASH);
    r[25] = key->ca_count;
    memcpy(&r[26], key->ca_hashes, (size_t)key->ca_count * URDOS_UI_KEY_HASH);
    r[106] = key->urls_len;
    memcpy(&r[107], key->urls, key->urls_len);
    s = file_write(card, KEY_AT(slot) + KEY_HEAD, crt, 5u * h);
    if (s == URDOS_UI_PLUGIN_STORE_OK) {
        s = file_write(card, KEY_AT(slot), r, sizeof(r));
    }
    return s;
}

/* ---- writes and draws of the running plug-in, each in a transaction of the card's own ------------------------------ */

static bool own_write(urdos_card *card, uint32_t at, const uint8_t *data, size_t len)
{
    bool seeded;

    if (card->platform == NULL || !urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    return urdos_card_own_commit(card, seeded, urdos_platform_file_write(card->platform, FID, at, data, len) == URDOS_PLATFORM_OK);
}

/* The running plug-in's PIN record written whole (a PIN modified, a PIN terminated). */
static bool own_pin_put(urdos_card *card, const urdos_ui_plugin_pin *pin)
{
    bool seeded;

    if (card->platform == NULL || !urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    return urdos_card_own_commit(card, seeded, urdos_ui_plugin_pin_put(card, UI.plug_pin, pin) == URDOS_UI_PLUGIN_STORE_OK);
}

/* The card's random numbers for the nonce and the blinding (as core/src/scp81.c's session_random). */
static bool plugin_random(void *context, uint8_t *out, size_t len)
{
    urdos_card *card = context;
    bool seeded;
    bool ok;

    if (card->random.seeded || card->platform == NULL) {
        return urdos_card_random(card, out, len) == URDOS_SW_OK;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = urdos_card_random(card, out, len) == URDOS_SW_OK;
    return urdos_card_own_commit(card, seeded, ok) && ok;
}

/* ---- the arguments ------------------------------------------------------------------------------------------------- */

#define F_VERIFIED 0x01u
#define F_PUK_PATH 0x02u
/* Row A223: the step's DISPLAY TEXT or GET INPUT is not in the TERMINAL PROFILE (issued). */
#define F_UNOFFERED 0x04u

typedef struct {
    uint8_t type;
    uint16_t id_at;
    uint16_t id_len;
    uint8_t charset;     /* P7 */
    uint8_t options;     /* the first Options octet, P7 and FP */
    uint16_t data_at;    /* TTBS, DTBS, C; nothing for CP */
    uint16_t data_len;
} args;

/* An LV whose length is BER coded onto 1, 2 or 3 bytes (ISO/IEC 7816-6, as clause 5's lengths). */
static bool ber_lv(const uint8_t *v, uint16_t len, uint16_t *at, uint16_t *value_len)
{
    uint16_t pos = *at;
    uint32_t n;

    if (pos >= len) {
        return false;
    }
    if (v[pos] < 0x80u) {
        n = v[pos];
        pos = (uint16_t)(pos + 1u);
    } else if (v[pos] == 0x81u && (uint32_t)pos + 2u <= len) {
        n = v[pos + 1u];
        pos = (uint16_t)(pos + 2u);
    } else if (v[pos] == 0x82u && (uint32_t)pos + 3u <= len) {
        n = ((uint32_t)v[pos + 1u] << 8) | v[pos + 2u];
        pos = (uint16_t)(pos + 3u);
    } else {
        return false;
    }
    if ((uint32_t)pos + n > len) {
        return false;
    }
    *at = pos;
    *value_len = (uint16_t)n;
    return true;
}

/*
 * The arguments of plug-in `nci` (clauses 9.1.2.1.3, 9.1.2.2.3, 9.1.2.3.3, 9.1.4.1.3): false is "Malformed, out of range, or
 * missing input parameters", "Syntax Error".
 */
static bool parse(uint16_t nci, const uint8_t *v, uint16_t len, args *a)
{
    uint16_t at = 1u;

    memset(a, 0, sizeof(*a));
    if (len < 1u || !urdos_ui_key_id_takes(nci, v[0])) {
        return false;
    }
    a->type = v[0];
    switch (a->type) {
    case URDOS_UI_KEY_ID_USER_KEY_HASH:
        a->id_len = URDOS_UI_KEY_HASH;
        break;
    case URDOS_UI_KEY_ID_RSA_KEY_INDEX:
    case URDOS_UI_KEY_ID_SECRET_KEY_INDEX:
        a->id_len = 1u;
        break;
    case URDOS_UI_KEY_ID_TRUSTED_KEY_HASHES:
        /* "LV, where the length is BER encoded onto 1, 2 or 3 bytes ..., and the value is the concatenation of all hash values". */
        if (!ber_lv(v, len, &at, &a->id_len) || a->id_len == 0u || a->id_len % URDOS_UI_KEY_HASH != 0u) {
            return false;
        }
        break;
    default:
        a->id_len = 0u;
        break;
    }
    if ((uint32_t)at + a->id_len > len) {
        return false;
    }
    a->id_at = at;
    at = (uint16_t)(at + a->id_len);
    if (nci == URDOS_UI_NCI_CP) {
        /* CP takes the key identifier alone. */
        return at == len;
    }
    if (nci == URDOS_UI_NCI_P7) {
        if (at >= len || (v[at] != URDOS_UI_P7_GSM && v[at] != URDOS_UI_P7_UCS2)) {
            return false;
        }
        a->charset = v[at];
        at = (uint16_t)(at + 1u);
    }
    if (nci == URDOS_UI_NCI_P7 || nci == URDOS_UI_NCI_FP) {
        /* Options: one octet or more, b8 the follow bit; a follow bit past the arguments is malformed. */
        if (at >= len) {
            return false;
        }
        a->options = v[at];
        while ((v[at] & URDOS_UI_OPTION_FOLLOW) != 0u) {
            at = (uint16_t)(at + 1u);
            if (at >= len) {
                return false;
            }
        }
        at = (uint16_t)(at + 1u);
    }
    a->data_at = at;
    a->data_len = (uint16_t)(len - at);
    switch (nci) {
    case URDOS_UI_NCI_P7:
        /* The TTBS "M"; in UCS2 whole characters. */
        return a->data_len > 0u && (a->charset != URDOS_UI_P7_UCS2 || a->data_len % 2u == 0u);
    default:
        /* FP: "B shall be equal to or greater than 16"; AD: "A shall be equal to or greater than 16". */
        return a->data_len >= 16u;
    }
}

/* The Input List's items one after the other (clause 7.7): an Inline Value rendered by method 1, a variable's content. */
static uint16_t render_inputs(urdos_card *card, const uint8_t *buf, uint16_t at, uint16_t end, uint16_t *out_len)
{
    uint16_t n = 0u;
    urdos_ui_tlv t;
    urdos_ui_tlv_result r;

    while ((r = urdos_ui_tlv_next(buf, end, &at, &t)) == URDOS_UI_TLV_OK) {
        if (t.tag == URDOS_UI_TAG_INLINE_VALUE) {
            uint16_t len = 0u;
            uint8_t type = URDOS_UI_TYPE_BINARY;
            uint16_t code = urdos_ui_inline_value(card, &t, &ARGS[n], (uint16_t)(URDOS_UI_PLUGIN_ARGS_MAX - n), &len, &type);

            if (code != URDOS_UI_ERR_NO_ERROR) {
                return code;
            }
            n = (uint16_t)(n + len);
        } else if (t.tag == URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST) {
            uint16_t i;

            for (i = 0u; i < t.data_len; i++) {
                uint8_t scratch[URDOS_UI_PLUGIN_ARGS_MAX];
                urdos_ui_value v;
                uint16_t code = urdos_ui_var_get(card, t.data[i], scratch, (uint16_t)sizeof(scratch), &v);

                if (code != URDOS_UI_ERR_NO_ERROR) {
                    return code;
                }
                if ((uint32_t)n + v.len > URDOS_UI_PLUGIN_ARGS_MAX) {
                    return URDOS_UI_ERR_MEMORY_MANAGEMENT;
                }
                if (v.len > 0u) {
                    memcpy(&ARGS[n], v.value, v.len);
                }
                n = (uint16_t)(n + v.len);
            }
        } else {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
    }
    *out_len = n;
    return (r == URDOS_UI_TLV_END) ? URDOS_UI_ERR_NO_ERROR : URDOS_UI_ERR_SYNTAX_ERROR;
}

/* The Execute Native Command's Input List and Variable Identifier List (clause 8.8), in that order, each optional. */
typedef struct {
    bool has_inputs;
    uint16_t inputs_at;
    uint16_t inputs_end;
    const uint8_t *outputs;
    uint16_t output_count;
} native_parts;

static bool native_of(urdos_card *card, uint16_t at, urdos_ui_tlv *t, native_parts *p)
{
    const uint8_t *page = card->ota_octets.ui->ui_page;
    uint16_t pos = at;
    urdos_ui_tlv inner;
    uint16_t end;

    memset(p, 0, sizeof(*p));
    if (urdos_ui_tlv_next(page, card->ota.ui.page_len, &pos, t) != URDOS_UI_TLV_OK || t->data_len < 2u) {
        return false;
    }
    pos = (uint16_t)((size_t)(t->data - page) + 2u);
    end = (uint16_t)(t->data - page + t->data_len);
    if (pos < end && urdos_ui_tlv_next(page, end, &pos, &inner) == URDOS_UI_TLV_OK && inner.tag == URDOS_UI_TAG_INPUT_LIST) {
        p->has_inputs = true;
        p->inputs_at = (uint16_t)(inner.data - page);
        p->inputs_end = (uint16_t)(p->inputs_at + inner.data_len);
    } else {
        pos = (uint16_t)((size_t)(t->data - page) + 2u);
    }
    if (pos < end) {
        if (urdos_ui_tlv_next(page, end, &pos, &inner) != URDOS_UI_TLV_OK || inner.tag != URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST || pos != end) {
            return false;
        }
        p->outputs = inner.data;
        p->output_count = inner.data_len;
    }
    return true;
}

/* ---- the steps ----------------------------------------------------------------------------------------------------- */

enum {
    S_NONE = 0,
    S_SHOW,             /* "Display TTBS" (D.1.1), "Request authorisation" (D.2.1, D.3.1) */
    S_SHOWN,            /* "Get Response", "Key pressed?" */
    S_SELECT,           /* "Select key" (E.1.1: "Select target PIN") */
    S_IDENT,            /* "User identification" (D.1.1.1, Figure D.2) */
    S_PIN_ASK,          /* Figure D.3 */
    S_PIN_GOT,
    S_PIN_WRONG_SHOWN,
    S_PIN_BLOCKED_SHOWN,
    S_PUK_ASK,          /* Figure D.4 */
    S_PUK_GOT,
    S_PUK_WRONG_SHOWN,
    S_TERMINATED_SHOWN,
    S_NEW_ASK,          /* Figure D.5 */
    S_NEW_GOT,
    S_CONFIRM_ASK,
    S_CONFIRM_GOT,
    S_NO_MATCH_SHOWN,
    S_OPERATE           /* "Generate signature", "Decrypt" */
};

void urdos_ui_plugin_clear(urdos_card *card)
{
    urdos_wipe(card->ota_octets.ui->ui_plugin_args, sizeof(card->ota_octets.ui->ui_plugin_args));
    urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
    urdos_wipe(card->ota_octets.ui->ui_plugin_new, sizeof(card->ota_octets.ui->ui_plugin_new));
    UI.plug_step = S_NONE;
    UI.plug_nci = 0u;
    UI.plug_key = 0u;
    UI.plug_pin = URDOS_UI_PLUGIN_NO_PIN;
    UI.plug_flags = 0u;
    UI.plug_args_len = 0u;
    UI.plug_entry_len = 0u;
    UI.plug_new_len = 0u;
    UI.plug_gr = 0u;
}

uint16_t urdos_ui_plugin_start(urdos_card *card, uint16_t at)
{
    urdos_ui_tlv t;
    native_parts p;
    uint16_t len = 0u;
    uint16_t code;
    args a;

    urdos_ui_plugin_clear(card);
    if (!native_of(card, at, &t, &p)) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    UI.plug_nci = (uint16_t)((t.data[0] << 8) | t.data[1]);
    if (p.has_inputs) {
        code = render_inputs(card, card->ota_octets.ui->ui_page, p.inputs_at, p.inputs_end, &len);
        if (code != URDOS_UI_ERR_NO_ERROR) {
            urdos_ui_plugin_clear(card);
            return code;
        }
    }
    if (!parse(UI.plug_nci, ARGS, len, &a)) {
        urdos_ui_plugin_clear(card);
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    UI.plug_args_len = len;
    /* P7 shows its TTBS first; FP and AD their authorisation request, unless personalised off; CP looks for its PIN. */
    UI.plug_step = (UI.plug_nci == URDOS_UI_NCI_CP) ? S_SELECT : S_SHOW;
    return URDOS_UI_ERR_NO_ERROR;
}

/* What the Execute Native Command's output list gets at the end (clause 9.1.1.4): the status code, then the output. */
static uint16_t outputs(urdos_card *card, uint8_t status, const uint8_t *out, uint16_t out_len, uint8_t type, bool has_output)
{
    urdos_ui_tlv t;
    native_parts p;
    uint16_t code = URDOS_UI_ERR_NO_ERROR;
    uint8_t ids[2] = { 0u, 0u };
    uint16_t count;

    if (!native_of(card, UI.plug_at, &t, &p)) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    count = p.output_count;
    if (count >= 1u) {
        ids[0] = p.outputs[0];
    }
    if (count >= 2u) {
        ids[1] = p.outputs[1];
    }
    if (count >= 1u) {
        code = urdos_ui_var_set(card, ids[0], URDOS_UI_TYPE_BINARY, &status, 1u);
    }
    if (code == URDOS_UI_ERR_NO_ERROR && count >= 2u && has_output) {
        code = urdos_ui_var_set(card, ids[1], type, out, out_len);
    }
    return code;
}

/* A termination state without the plug-in's own data: its status code and its textual output. */
static urdos_ui_plugin_step end_with(urdos_card *card, urdos_ui_plugin_end end, uint16_t *code)
{
    uint8_t status = 0u;
    const char *text = NULL;

    if (!urdos_ui_plugin_end_of(UI.plug_nci, end, &status, &text)) {
        *code = URDOS_UI_ERR_EXECUTION_ERROR;
        return URDOS_UI_PLUGIN_DONE;
    }
    *code = outputs(card, status, (const uint8_t *)text, (text != NULL) ? (uint16_t)strlen(text) : 0u, URDOS_UI_TYPE_SMS_DEFAULT,
                    text != NULL);
    return URDOS_UI_PLUGIN_DONE;
}

static urdos_ui_plugin_step fail(uint16_t *code, uint16_t error)
{
    *code = error;
    return URDOS_UI_PLUGIN_DONE;
}

/* A Text string object of `text` in the coding of `type` (unpacked SMS default, or UCS2). */
static bool text_object(uint8_t *objects, uint16_t cap, uint16_t *at, uint8_t type, const uint8_t *text, uint16_t len)
{
    uint8_t v[TEXT_MAX + 1u];

    if (len > TEXT_MAX) {
        return false;
    }
    /* TS 102 223 v18.3 clause 8.15: '08' UCS2, '00' SMS packed, '04' unpacked (binary and unknown go as unpacked). */
    v[0] = (type == URDOS_UI_TYPE_UCS2) ? 0x08u : ((type == URDOS_UI_TYPE_SMS_PACKED) ? 0x00u : DCS_UNPACKED);
    if (len > 0u) {
        memcpy(&v[1], text, len);
    }
    return urdos_ctlv_put(objects, cap, at, CR | TAG_TEXT_STRING, v, (uint16_t)(len + 1u));
}

static bool show(urdos_card *card, uint8_t type, const uint8_t *text, uint16_t len)
{
    uint8_t objects[TEXT_MAX + 8u];
    uint16_t n = 0u;

    if (!urdos_toolkit_offers_command(card, CMD_DISPLAY_TEXT)) {
        UI.plug_flags = (uint8_t)(UI.plug_flags | F_UNOFFERED);
        return false;
    }
    return text_object(objects, (uint16_t)sizeof(objects), &n, type, text, len)
           && urdos_proactive_issue(card, URDOS_UI_OWNER, CMD_DISPLAY_TEXT, SHOW_QUALIFIER, DEVICE_DISPLAY, objects, n);
}

/* "The maximum and minimum length restrictions on the PIN value shall be included into the GET INPUT command". */
static bool ask(urdos_card *card, uint8_t type, const uint8_t *text, uint16_t len)
{
    uint8_t objects[TEXT_MAX + 16u];
    uint16_t n = 0u;
    uint8_t lengths[2];
    urdos_ui_plugin_settings s;

    if (!urdos_toolkit_offers_command(card, CMD_GET_INPUT)) {
        UI.plug_flags = (uint8_t)(UI.plug_flags | F_UNOFFERED);
        return false;
    }
    (void)urdos_ui_plugin_settings_get(card, &s);
    lengths[0] = s.pin_min;
    lengths[1] = s.pin_max;
    return text_object(objects, (uint16_t)sizeof(objects), &n, type, text, len)
           && urdos_ctlv_put(objects, (uint16_t)sizeof(objects), &n, CR | TAG_RESPONSE_LENGTH, lengths, 2u)
           && urdos_proactive_issue(card, URDOS_UI_OWNER, CMD_GET_INPUT, ASK_QUALIFIER, URDOS_CAT_DEVICE_TERMINAL, objects, n);
}

/* Appended to a text of `type`: SMS default octets as they are, or each as its UCS2 character (clause 7.5's conversion). */
static bool append(uint8_t *text, uint16_t *len, uint16_t cap, uint8_t type, const uint8_t *add, uint16_t add_len)
{
    uint16_t n = 0u;

    if (type == URDOS_UI_TYPE_UCS2) {
        if (!urdos_ui_sms_to_ucs2(add, add_len, &text[*len], (uint16_t)(cap - *len), &n)) {
            return false;
        }
    } else {
        if ((uint32_t)*len + add_len > cap) {
            return false;
        }
        memcpy(&text[*len], add, add_len);
        n = add_len;
    }
    *len = (uint16_t)(*len + n);
    return true;
}

/*
 * Prompt `number`'s text (E.3.1 items 3, 4: personalised, UCS2 or the GSM default alphabet), the PIN's own "Enter PIN" first
 * (E.3.2 item 2), else the table's example; the authorisation prompt has none.
 */
static void prompt(urdos_card *card, uint8_t number, uint8_t *text, uint16_t cap, uint16_t *len, uint8_t *type)
{
    uint8_t key[2] = { number, UI.plug_pin };
    const char *example = NULL;
    urdos_ui_prompt_kind kind;

    *len = 0u;
    *type = URDOS_UI_TYPE_SMS_DEFAULT;
    if (number == 1u && UI.plug_pin != URDOS_UI_PLUGIN_NO_PIN && urdos_ui_stored_text(card, URDOS_UI_REC_PLUG_IN_TEXT, key, 2u, text, cap, len, type)) {
        return;
    }
    if (urdos_ui_stored_text(card, URDOS_UI_REC_PLUG_IN_TEXT, key, 1u, text, cap, len, type)) {
        return;
    }
    *len = 0u;
    *type = URDOS_UI_TYPE_SMS_DEFAULT;
    if (urdos_ui_prompt_of(number, &example, &kind)) {
        *len = (uint16_t)strlen(example);
        memcpy(text, example, *len);
    }
}

/* A prompt shown, with the attempts left after it when `count` (rows 2 and 5: "concatenated with the number of attempts left"). */
static bool show_prompt(urdos_card *card, uint8_t number, bool count, uint8_t left)
{
    uint8_t text[TEXT_MAX];
    uint16_t len;
    uint8_t type;
    uint8_t d[3];
    uint16_t dn = 0u;

    prompt(card, number, text, sizeof(text), &len, &type);
    if (count) {
        if (left >= 10u) {
            d[dn++] = (uint8_t)('0' + left / 10u);
        }
        d[dn++] = (uint8_t)('0' + left % 10u);
        if (!append(text, &len, sizeof(text), type, d, dn)) {
            return false;
        }
    }
    return show(card, type, text, len);
}

static bool ask_prompt(urdos_card *card, uint8_t number)
{
    uint8_t text[TEXT_MAX];
    uint16_t len;
    uint8_t type;

    prompt(card, number, text, sizeof(text), &len, &type);
    return ask(card, type, text, len);
}

/*
 * D.2.1, D.3.1: the authorisation prompt and the authorisation value, "a two-digit hexadecimal representation for every byte"
 * in "0123456789ABCDEF", the last octets of the data (16 by default, D.4.1 item 4) from the most significant, "grouped
 * 4-and-4, with space between the groups".
 */
static bool show_authorisation(urdos_card *card, const args *a)
{
    static const char hex[] = "0123456789ABCDEF";
    uint8_t text[TEXT_MAX];
    uint8_t value[16u * 2u + 7u];
    uint16_t len;
    uint16_t vn = 0u;
    uint8_t type;
    urdos_ui_plugin_settings s;
    uint16_t shown;
    uint16_t i;
    uint16_t digit = 0u;

    (void)urdos_ui_plugin_settings_get(card, &s);
    shown = (a->data_len < s.authorisation_octets) ? a->data_len : s.authorisation_octets;
    if (shown > 16u) {
        shown = 16u;
    }
    for (i = (uint16_t)(a->data_len - shown); i < a->data_len; i++) {
        uint8_t o = ARGS[a->data_at + i];
        uint8_t k;

        for (k = 0u; k < 2u; k++) {
            if (digit > 0u && digit % 4u == 0u) {
                value[vn++] = 0x20u;
            }
            value[vn++] = (uint8_t)hex[(k == 0u) ? (o >> 4) : (o & 0x0Fu)];
            digit++;
        }
    }
    prompt(card, URDOS_UI_PROMPT_AUTHORISATION, text, sizeof(text), &len, &type);
    return append(text, &len, sizeof(text), type, value, vn) && show(card, type, text, len);
}

/* ---- "Select key" -------------------------------------------------------------------------------------------------- */

static uint8_t use_of(uint16_t nci)
{
    switch (nci) {
    case URDOS_UI_NCI_P7:
        return URDOS_UI_KEY_USE_P7;
    case URDOS_UI_NCI_FP:
        return URDOS_UI_KEY_USE_FP;
    case URDOS_UI_NCI_AD:
        return URDOS_UI_KEY_USE_AD;
    default:
        /* CP changes a key's PIN and uses no key: any use. */
        return URDOS_UI_KEY_USE_P7 | URDOS_UI_KEY_USE_FP | URDOS_UI_KEY_USE_AD;
    }
}

/*
 * The key the arguments name, among those whose use allows the plug-in (clause 9.1.1.3: "key usage enforcement shall be
 * implemented in every security plug-in"): '00' the first in record order, '01' the one of that key hash, '02' one
 * certified by one of the CAs (its personalised CA key hashes), '03' the one of that AKI; '04' none (no secret keys: X7).
 */
static bool select_key(urdos_card *card, const args *a, uint8_t *slot)
{
    uint8_t s;
    urdos_ui_plugin_key k;
    const uint8_t *id = &ARGS[a->id_at];

    for (s = 0u; s < URDOS_UI_PLUGIN_KEYS; s++) {
        bool match = false;

        if (!urdos_ui_plugin_key_get(card, s, &k) || (k.usage & use_of(UI.plug_nci)) == 0u) {
            continue;
        }
        switch (a->type) {
        case URDOS_UI_KEY_ID_NONE:
            match = true;
            break;
        case URDOS_UI_KEY_ID_USER_KEY_HASH:
            match = memcmp(k.key_hash, id, URDOS_UI_KEY_HASH) == 0;
            break;
        case URDOS_UI_KEY_ID_TRUSTED_KEY_HASHES: {
            uint16_t i;
            uint8_t c;

            for (i = 0u; !match && i < a->id_len; i = (uint16_t)(i + URDOS_UI_KEY_HASH)) {
                for (c = 0u; !match && c < k.ca_count; c++) {
                    match = memcmp(k.ca_hashes[c], &id[i], URDOS_UI_KEY_HASH) == 0;
                }
            }
            break;
        }
        case URDOS_UI_KEY_ID_RSA_KEY_INDEX:
            match = k.index == id[0];
            break;
        default:
            match = false;
            break;
        }
        if (match) {
            *slot = s;
            return true;
        }
    }
    return false;
}

/* ---- "User identification" ----------------------------------------------------------------------------------------- */

/* The entry against a value of the PIN record: the same length and the same octets, in a time the values do not change. */
static bool entry_is(const urdos_card *card, const uint8_t *value, uint8_t len)
{
    uint8_t a[URDOS_UI_PIN_MAX];
    uint8_t b[URDOS_UI_PIN_MAX];
    bool same;

    memset(a, 0xFF, sizeof(a));
    memset(b, 0xFF, sizeof(b));
    if (UI.plug_entry_len <= URDOS_UI_PIN_MAX) {
        memcpy(a, card->ota_octets.ui->ui_plugin_entry, UI.plug_entry_len);
    }
    if (len <= URDOS_UI_PIN_MAX) {
        memcpy(b, value, len);
    }
    same = urdos_same_octets(a, b, sizeof(a));
    same = same && UI.plug_entry_len == len;
    urdos_wipe(a, sizeof(a));
    urdos_wipe(b, sizeof(b));
    return same;
}

/*
 * One presentation of the entry against the PIN (`puk` false) or its PUK: the attempt counted and on the storage before the
 * value is looked at (as core/src/pin.c), the counter full again when it matched. -1: the counter could not be written.
 */
static int present(urdos_card *card, bool puk, urdos_ui_plugin_pin *pin)
{
    uint8_t *left = puk ? &pin->puk_tries_left : &pin->tries_left;
    uint32_t at = PIN_AT(UI.plug_pin) + (puk ? PIN_PUK_TRIES_LEFT : PIN_TRIES_LEFT);
    bool same;

    if (*left == 0u) {
        return 0;
    }
    *left = (uint8_t)(*left - 1u);
    if (!own_write(card, at, left, 1u)) {
        return -1;
    }
    same = puk ? entry_is(card, pin->puk, pin->puk_len) : entry_is(card, pin->value, pin->len);
    if (!same) {
        return 0;
    }
    *left = puk ? pin->puk_tries : pin->tries;
    return own_write(card, at, left, 1u) ? 1 : -1;
}

/* After "User identification": "Generate signature" or "Decrypt"; CP ends there. */
static uint8_t identified(urdos_card *card)
{
    UI.plug_flags = (uint8_t)(UI.plug_flags | F_VERIFIED);
    return (UI.plug_nci == URDOS_UI_NCI_CP) ? S_NEW_ASK : S_OPERATE;
}

/* ---- "Generate signature", "Decrypt" ------------------------------------------------------------------------------- */

/* The Functional Output as it is built: `full` once something did not fit ("Problem in memory management"). */
typedef struct {
    uint8_t b[URDOS_UI_PLUGIN_OUT_MAX];
    uint16_t n;
    bool full;
} outbuf;

static void put_octets(outbuf *o, const uint8_t *v, uint16_t len)
{
    if (o->full || (uint32_t)o->n + len > sizeof(o->b)) {
        o->full = true;
        return;
    }
    if (len > 0u) {
        memcpy(&o->b[o->n], v, len);
    }
    o->n = (uint16_t)(o->n + len);
}

static void put_one(outbuf *o, uint8_t v)
{
    put_octets(o, &v, 1u);
}

/* "k, siLen and ttbsLen shall all be encoded in two bytes, big endian". */
static void put_two(outbuf *o, uint16_t v)
{
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    put_octets(o, b, 2u);
}

/* Room for `len` octets the caller writes itself at `o->b[o->n]`; NULL when there is none. */
static uint8_t *room(outbuf *o, uint16_t len)
{
    if (o->full || (uint32_t)o->n + len > sizeof(o->b)) {
        o->full = true;
        return NULL;
    }
    return &o->b[o->n];
}

/*
 * The SignerInfos of D.1.2.3 and D.2.2.2: siLen, then the ICCID, the AKI, the key hash and the URLs the Options ask for,
 * in that order (the pseudo-code's: the length is summed in another order, which changes nothing). False when the ICCID
 * asked for cannot be read.
 */
static bool signer_infos(urdos_card *card, const args *a, const urdos_ui_plugin_key *k, outbuf *o)
{
    uint16_t si;
    uint8_t iccid_scratch[16];
    urdos_ui_value iccid;
    bool want_iccid = (a->options & URDOS_UI_OPTION_ICCID) != 0u;
    bool want_index = (a->options & URDOS_UI_OPTION_KEY_INDEX) != 0u;
    bool want_hash = (a->options & URDOS_UI_OPTION_KEY_HASH) != 0u;
    bool want_urls = (a->options & URDOS_UI_OPTION_CERTIFICATE) != 0u;
    uint16_t at;

    memset(&iccid, 0, sizeof(iccid));
    /* "iccid: The (raw) ICCID", opaque iccid[10] (D.2.3): EF.ICCID's ten octets as variable '00' holds them. */
    if (want_iccid && (urdos_ui_var_get(card, URDOS_UI_VAR_ICCID, iccid_scratch, (uint16_t)sizeof(iccid_scratch), &iccid) != URDOS_UI_ERR_NO_ERROR
                       || iccid.len != 10u)) {
        return false;
    }
    si = (uint16_t)((want_hash ? 21u : 0u) + (want_iccid ? 11u : 0u) + (want_index ? 2u : 0u));
    if (want_urls) {
        /* "z := z + urlLen + 2": the "05", the length and the URL; the list holds each as its length and its octets. */
        for (at = 0u; at < k->urls_len; at = (uint16_t)(at + 1u + k->urls[at])) {
            si = (uint16_t)(si + k->urls[at] + 2u);
        }
    }
    put_two(o, si);
    if (want_iccid) {
        put_one(o, URDOS_UI_SIGNER_INFO_ICCID);
        put_octets(o, iccid.value, 10u);
    }
    if (want_index) {
        put_one(o, URDOS_UI_SIGNER_INFO_AKI);
        put_one(o, k->index);
    }
    if (want_hash) {
        put_one(o, URDOS_UI_SIGNER_INFO_SHA_KEY_HASH);
        put_octets(o, k->key_hash, URDOS_UI_KEY_HASH);
    }
    if (want_urls) {
        for (at = 0u; at < k->urls_len; at = (uint16_t)(at + 1u + k->urls[at])) {
            put_one(o, URDOS_UI_SIGNER_INFO_CERTIFICATE_URL);
            put_octets(o, &k->urls[at], (uint16_t)(1u + k->urls[at]));
        }
    }
    return true;
}

/* D.1.2: template expansion, signing, output formatting; false when the library or the card's random numbers fail. */
static bool p7_output(urdos_card *card, const args *a, const urdos_ui_plugin_key *k, const urdos_rsa_crt_key *key, outbuf *o)
{
    uint8_t md[URDOS_SHA1_LEN];
    uint8_t nonce[URDOS_UI_P7_NONCE];
    uint8_t attributes[URDOS_UI_P7_ATTRIBUTES];
    uint8_t h[URDOS_SHA1_LEN];
    uint16_t k_len = (uint16_t)(2u * k->half);
    uint8_t *s;

    /* Step 1: R, an 8 byte nonce; step 2: MD = SHA-1(TTBS); M the buffer with both in place. */
    if (!plugin_random(card, nonce, sizeof(nonce)) || !urdos_sha1(&ARGS[a->data_at], a->data_len, md)) {
        return false;
    }
    urdos_ui_p7_attributes(nonce, md, attributes);
    /* D.1.2.2: S = RSASSA-PKCS1-v1_5-SIGN(K, M), "The hash function required in EMSA-PKCS1-v1_5-ENCODE shall be SHA-1". */
    if (!urdos_sha1(attributes, sizeof(attributes), h)) {
        return false;
    }
    put_one(o, 0x01u);
    put_one(o, 0x01u);
    put_two(o, k_len);
    s = room(o, k_len);
    if (s != NULL) {
        if (!urdos_rsa_sign_v15(key, plugin_random, card, true, h, sizeof(h), s, k_len)) {
            return false;
        }
        o->n = (uint16_t)(o->n + k_len);
    }
    if (!signer_infos(card, a, k, o)) {
        return false;
    }
    put_one(o, 0x01u);
    put_two(o, (a->charset == URDOS_UI_P7_UCS2) ? URDOS_UI_P7_CHARSET_UCS2 : URDOS_UI_P7_CHARSET_GSM);
    if ((a->options & URDOS_UI_OPTION_CONTENT) != 0u) {
        put_one(o, 0x01u);
        put_two(o, a->data_len);
        put_octets(o, &ARGS[a->data_at], a->data_len);
    } else {
        put_one(o, 0x00u);
    }
    if ((a->options & URDOS_UI_OPTION_MESSAGE_DIGEST) != 0u) {
        put_one(o, 0x1Eu);
        put_one(o, 0x80u);
        put_octets(o, md, sizeof(md));
    } else {
        put_one(o, 0x09u);
    }
    put_one(o, 0x02u);
    put_octets(o, nonce, sizeof(nonce));
    return true;
}

static urdos_ui_plugin_step operate(urdos_card *card, uint16_t *code)
{
    outbuf o;
    uint8_t *crt = card->ota_octets.ui->ui_item;
    urdos_ui_plugin_key k;
    urdos_rsa_crt_key key;
    uint16_t k_len;
    uint8_t *s;
    args a;
    bool ok = true;

    memset(&o, 0, sizeof(o));
    if (!parse(UI.plug_nci, ARGS, UI.plug_args_len, &a) || !urdos_ui_plugin_key_get(card, UI.plug_key, &k)) {
        return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
    }
    k_len = (uint16_t)(2u * k.half);
    /* AD: "A byte string of the same (byte) length as the modulus of the decryption key": out of range otherwise. */
    if (UI.plug_nci == URDOS_UI_NCI_AD && a.data_len != k_len) {
        return fail(code, URDOS_UI_ERR_SYNTAX_ERROR);
    }
    if (!file_read(card, KEY_AT(UI.plug_key) + KEY_HEAD, crt, 5u * k.half)) {
        urdos_wipe(crt, 5u * k.half);
        return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
    }
    key.p = crt;
    key.q = &crt[k.half];
    key.pq = &crt[2u * k.half];
    key.dp = &crt[3u * k.half];
    key.dq = &crt[4u * k.half];
    key.half = k.half;
    switch (UI.plug_nci) {
    case URDOS_UI_NCI_P7:
        ok = p7_output(card, &a, &k, &key, &o);
        break;
    case URDOS_UI_NCI_FP:
        /* D.2.2.1: S = RSASSA-PKCS1-v1_5-SIGN(K, DTBS), from step 3 with T = DTBS; D.2.2.2: B := "02" || k || S || SignerInfos. */
        put_one(&o, 0x02u);
        put_two(&o, k_len);
        s = room(&o, k_len);
        if (s != NULL) {
            ok = urdos_rsa_sign_v15(&key, plugin_random, card, false, &ARGS[a.data_at], a.data_len, s, k_len);
            o.n = (uint16_t)(o.n + k_len);
        }
        ok = ok && signer_infos(card, &a, &k, &o);
        break;
    default:
        /* D.3.2: c = OS2IP(C), m = RSADP(K, c), M = I2OSP(m, k), "the Functional Output". */
        s = room(&o, k_len);
        if (s != NULL) {
            ok = urdos_rsa_private_raw(&key, plugin_random, card, &ARGS[a.data_at], a.data_len, s);
            o.n = k_len;
        }
        break;
    }
    urdos_wipe(crt, 5u * k.half);
    if (!ok || o.full) {
        urdos_wipe(&o, sizeof(o));
        return fail(code, ok ? URDOS_UI_ERR_MEMORY_MANAGEMENT : URDOS_UI_ERR_EXECUTION_ERROR);
    }
    *code = outputs(card, URDOS_UI_PS_OK, o.b, o.n, URDOS_UI_TYPE_BINARY, true);
    urdos_wipe(&o, sizeof(o));
    return URDOS_UI_PLUGIN_DONE;
}

/* ---- the turns ----------------------------------------------------------------------------------------------------- */

static urdos_ui_plugin_step issued(urdos_card *card, bool ok, uint16_t *code)
{
    if (!ok) {
        /*
         * A223: a DISPLAY TEXT or GET INPUT the TERMINAL PROFILE does not offer (TS 102 223 v18.3
         * clause 5.2 byte 3 bits 1 and 3) is not sent: "USAT Command could not be delivered to UE" (TS
         * 31.113 v8.0.0 clause 8.7, '6F09'). A plug-in personalised to need neither runs without them.
         */
        if ((UI.plug_flags & F_UNOFFERED) != 0u) {
            *code = URDOS_UI_ERR_USAT_COMMAND_FAILED;
            return URDOS_UI_PLUGIN_DONE;
        }
        /* The command could not be made (a text too long for it): no structure for the user, "Problem in memory management". */
        *code = URDOS_UI_ERR_MEMORY_MANAGEMENT;
        return URDOS_UI_PLUGIN_DONE;
    }
    return URDOS_UI_PLUGIN_ISSUED;
}

static bool cancelled(const urdos_card *card)
{
    return UI.plug_gr > GR_CONFIRM_LAST;
}

/* A new PIN entered twice is a PIN: digits only (the prompts' "digits only"), within the shared lengths (E.3.1 item 6). */
static bool new_pin_valid(urdos_card *card)
{
    urdos_ui_plugin_settings s;

    (void)urdos_ui_plugin_settings_get(card, &s);
    return UI.plug_new_len >= s.pin_min && UI.plug_new_len <= s.pin_max && digits(card->ota_octets.ui->ui_plugin_new, UI.plug_new_len);
}

urdos_ui_plugin_step urdos_ui_plugin_turn(urdos_card *card, uint16_t *code)
{
    urdos_ui_plugin_pin pin;
    args a;
    int r;

    *code = URDOS_UI_ERR_NO_ERROR;
    if (!parse(UI.plug_nci, ARGS, UI.plug_args_len, &a)) {
        return fail(code, URDOS_UI_ERR_SYNTAX_ERROR);
    }
    switch (UI.plug_step) {
    case S_SHOW: {
        urdos_ui_plugin_settings s;

        UI.plug_step = S_SHOWN;
        if (UI.plug_nci == URDOS_UI_NCI_P7) {
            return issued(card, show(card, (a.charset == URDOS_UI_P7_UCS2) ? URDOS_UI_TYPE_UCS2 : URDOS_UI_TYPE_SMS_DEFAULT,
                                        &ARGS[a.data_at], a.data_len), code);
        }
        (void)urdos_ui_plugin_settings_get(card, &s);
        if (!s.authorisation) {
            /* D.4.1 item 2: the request and its confirmation personalised off. */
            UI.plug_step = S_SELECT;
            return URDOS_UI_PLUGIN_AGAIN;
        }
        return issued(card, show_authorisation(card, &a), code);
    }
    case S_SHOWN:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        UI.plug_step = S_SELECT;
        return URDOS_UI_PLUGIN_AGAIN;
    case S_SELECT: {
        urdos_ui_plugin_key k;
        uint8_t slot = 0u;

        if (!select_key(card, &a, &slot) || !urdos_ui_plugin_key_get(card, slot, &k)) {
            return end_with(card, URDOS_UI_END_NO_KEY, code);
        }
        /* CP: "Can not locate target PIN" is NO KEY too. */
        if (UI.plug_nci == URDOS_UI_NCI_CP && k.pin == URDOS_UI_PLUGIN_NO_PIN) {
            return end_with(card, URDOS_UI_END_NO_KEY, code);
        }
        UI.plug_key = slot;
        UI.plug_pin = k.pin;
        UI.plug_step = S_IDENT;
        return URDOS_UI_PLUGIN_AGAIN;
    }
    case S_IDENT:
        /* E.3.2 item 1: "A key that is not linked to a PIN shall not be subjected to PIN verification". */
        if (UI.plug_pin == URDOS_UI_PLUGIN_NO_PIN) {
            UI.plug_step = identified(card);
            return URDOS_UI_PLUGIN_AGAIN;
        }
        if (!urdos_ui_plugin_pin_get(card, UI.plug_pin, &pin) || pin.terminated) {
            /* Figure D.2: "PIN terminated?" YES: "Execution Error"; a key whose PIN record is gone is refused the same way. */
            return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
        }
        if (pin.tries_left == 0u) {
            /* "PIN blocked?" YES: "Verify PUK"; without a PUK, PIN BLOCKED. */
            if (!pin.has_puk || pin.puk_tries_left == 0u) {
                urdos_wipe(&pin, sizeof(pin));
                return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
            }
            UI.plug_step = S_PUK_ASK;
        } else {
            UI.plug_step = S_PIN_ASK;
        }
        urdos_wipe(&pin, sizeof(pin));
        return URDOS_UI_PLUGIN_AGAIN;
    case S_PIN_ASK:
        UI.plug_step = S_PIN_GOT;
        return issued(card, ask_prompt(card, 1u), code);
    case S_PIN_GOT:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        if (!urdos_ui_plugin_pin_get(card, UI.plug_pin, &pin)) {
            return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
        }
        r = present(card, false, &pin);
        urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
        UI.plug_entry_len = 0u;
        if (r < 0) {
            urdos_wipe(&pin, sizeof(pin));
            return fail(code, URDOS_UI_ERR_MEMORY_MANAGEMENT);
        }
        if (r > 0) {
            urdos_wipe(&pin, sizeof(pin));
            UI.plug_step = identified(card);
            return URDOS_UI_PLUGIN_AGAIN;
        }
        /* Figure D.3: "Wrong PIN. Attempts left: n" (PT 2), or "PIN blocked" (PT 3) and "Execution Error". */
        UI.plug_step = (pin.tries_left > 0u) ? S_PIN_WRONG_SHOWN : S_PIN_BLOCKED_SHOWN;
        r = (pin.tries_left > 0u) ? show_prompt(card, 2u, true, pin.tries_left) : show_prompt(card, 3u, false, 0u);
        urdos_wipe(&pin, sizeof(pin));
        return issued(card, r != 0, code);
    case S_PIN_WRONG_SHOWN:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        UI.plug_step = S_PIN_ASK;
        return URDOS_UI_PLUGIN_AGAIN;
    case S_PIN_BLOCKED_SHOWN:
    case S_TERMINATED_SHOWN:
        return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
    case S_PUK_ASK:
        UI.plug_step = S_PUK_GOT;
        return issued(card, ask_prompt(card, 4u), code);
    case S_PUK_GOT:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        if (!urdos_ui_plugin_pin_get(card, UI.plug_pin, &pin)) {
            return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
        }
        r = present(card, true, &pin);
        urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
        UI.plug_entry_len = 0u;
        if (r < 0) {
            urdos_wipe(&pin, sizeof(pin));
            return fail(code, URDOS_UI_ERR_MEMORY_MANAGEMENT);
        }
        if (r > 0) {
            urdos_wipe(&pin, sizeof(pin));
            UI.plug_flags = (uint8_t)(UI.plug_flags | F_PUK_PATH);
            UI.plug_step = S_NEW_ASK;
            return URDOS_UI_PLUGIN_AGAIN;
        }
        if (pin.puk_tries_left > 0u) {
            uint8_t left = pin.puk_tries_left;

            urdos_wipe(&pin, sizeof(pin));
            UI.plug_step = S_PUK_WRONG_SHOWN;
            return issued(card, show_prompt(card, 5u, true, left), code);
        }
        /* Figure D.4: the last PUK attempt failed: "PIN terminated" (PT 6), unrecoverable (E.3.2 item 6), "Execution Error". */
        pin.terminated = true;
        r = own_pin_put(card, &pin) ? 1 : 0;
        urdos_wipe(&pin, sizeof(pin));
        if (r == 0) {
            return fail(code, URDOS_UI_ERR_MEMORY_MANAGEMENT);
        }
        UI.plug_step = S_TERMINATED_SHOWN;
        return issued(card, show_prompt(card, 6u, false, 0u), code);
    case S_PUK_WRONG_SHOWN:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        UI.plug_step = S_PUK_ASK;
        return URDOS_UI_PLUGIN_AGAIN;
    case S_NEW_ASK:
        UI.plug_step = S_NEW_GOT;
        return issued(card, ask_prompt(card, 7u), code);
    case S_NEW_GOT:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        memcpy(card->ota_octets.ui->ui_plugin_new, card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_new));
        UI.plug_new_len = UI.plug_entry_len;
        urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
        UI.plug_entry_len = 0u;
        UI.plug_step = S_CONFIRM_ASK;
        return URDOS_UI_PLUGIN_AGAIN;
    case S_CONFIRM_ASK:
        UI.plug_step = S_CONFIRM_GOT;
        return issued(card, ask_prompt(card, 8u), code);
    case S_CONFIRM_GOT: {
        bool match;

        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        match = UI.plug_new_len != ENTRY_NONE && entry_is(card, card->ota_octets.ui->ui_plugin_new, UI.plug_new_len);
        urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
        UI.plug_entry_len = 0u;
        if (!match) {
            /* Figure D.5: "No match. Try again" (PT 9), then the procedure again. */
            urdos_wipe(card->ota_octets.ui->ui_plugin_new, sizeof(card->ota_octets.ui->ui_plugin_new));
            UI.plug_new_len = 0u;
            UI.plug_step = S_NO_MATCH_SHOWN;
            return issued(card, show_prompt(card, 9u, false, 0u), code);
        }
        /* E.1.1: "The maximum and minimum length restrictions on the PIN value shall be checked before PIN modification". */
        if (!new_pin_valid(card) || !urdos_ui_plugin_pin_get(card, UI.plug_pin, &pin)) {
            return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
        }
        /* MODIFY PIN: the value the user entered twice, its attempts whole again. */
        memset(pin.value, 0xFF, sizeof(pin.value));
        memcpy(pin.value, card->ota_octets.ui->ui_plugin_new, UI.plug_new_len);
        pin.len = UI.plug_new_len;
        pin.tries_left = pin.tries;
        urdos_wipe(card->ota_octets.ui->ui_plugin_new, sizeof(card->ota_octets.ui->ui_plugin_new));
        UI.plug_new_len = 0u;
        r = own_pin_put(card, &pin) ? 1 : 0;
        urdos_wipe(&pin, sizeof(pin));
        if (r == 0) {
            return fail(code, URDOS_UI_ERR_MEMORY_MANAGEMENT);
        }
        /* CP: FINISHED ("the "Enter new PIN" procedure shall only be executed once" after a PUK); the others go on to their key. */
        if (UI.plug_nci == URDOS_UI_NCI_CP) {
            return end_with(card, URDOS_UI_END_FINISHED, code);
        }
        UI.plug_flags = (uint8_t)(UI.plug_flags | F_VERIFIED);
        UI.plug_step = S_OPERATE;
        return URDOS_UI_PLUGIN_AGAIN;
    }
    case S_NO_MATCH_SHOWN:
        if (cancelled(card)) {
            return end_with(card, URDOS_UI_END_CANCEL, code);
        }
        UI.plug_step = S_NEW_ASK;
        return URDOS_UI_PLUGIN_AGAIN;
    case S_OPERATE:
        if ((UI.plug_flags & F_VERIFIED) == 0u) {
            return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
        }
        return operate(card, code);
    default:
        return fail(code, URDOS_UI_ERR_EXECUTION_ERROR);
    }
}

void urdos_ui_plugin_outcome(urdos_card *card, uint8_t gr, const uint8_t *response, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    UI.plug_gr = gr;
    urdos_wipe(card->ota_octets.ui->ui_plugin_entry, sizeof(card->ota_octets.ui->ui_plugin_entry));
    UI.plug_entry_len = 0u;
    if (gr > GR_CONFIRM_LAST || response == NULL || !urdos_cat_object(response, len, TAG_TEXT_STRING, &v, &n)) {
        return;
    }
    /* The entry the GET INPUT asked for, unpacked SMS default digits; any other coding or length is no PIN. */
    if (n < 1u || v[0] != DCS_UNPACKED || n - 1u > URDOS_UI_PIN_MAX) {
        UI.plug_entry_len = ENTRY_NONE;
        return;
    }
    memcpy(card->ota_octets.ui->ui_plugin_entry, &v[1], (size_t)(n - 1u));
    UI.plug_entry_len = (uint8_t)(n - 1u);
}
