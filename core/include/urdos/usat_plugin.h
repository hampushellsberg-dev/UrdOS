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
 * UrdOS: the USAT Interpreter's plug-ins (3GPP TS 31.113 v8.0.0 clause 9.1.2, 9.1.4.1, Annex D and Annex E.1, E.3): P7
 * ('00 01'), FP ('00 02'), AD ('00 03') and CP ('00 08'), run by Execute Native Command (clause 8.8) as a conversation
 * of DISPLAY TEXT and GET INPUT commands with the user, over the RSA keys, PINs and PUKs personalisation gives them in
 * a platform file of their own (URDOS_PLATFORM_FILE_UI_PLUGINS). RP ('00 09') and the triple DES plug-ins are X7.
 *
 * What the annexes take from elsewhere and how it is met here: the public key hashes (the key hash of a key, the trusted CA
 * key hashes, "encoded as specified in [14]", WAP-261 WTLS) are personalised with the key and compared octet for octet, so
 * the card computes none (D.4.1 items 5 and 6: "updatable through an administrative task at personalisation time"); the
 * SignedContent and WrappedContent are built from D.1.2.3's and D.2.2.2's pseudo-code alone, not held against WAP-161 (the
 * WMLScript Crypto Library, [13]), which the library does not hold; the PKCS #9 attributes of D.1.2.1 are RFC 2985's.
 */
#ifndef URDOS_USAT_PLUGIN_H
#define URDOS_USAT_PLUGIN_H

#include <stdbool.h>
#include <stdint.h>

struct urdos_card;

/* ---- clause 9.1.1.4 and the plug-ins' "Errors" tables: the Plug-in Status Codes ------------------------------------ */

/* X(code, name): the three codes of clauses 9.1.2.1.6, 9.1.2.2.6, 9.1.2.3.6 and 9.1.4.1.6, the same in each. */
#define URDOS_UI_PS_TABLE(X) \
    X(0x00u, OK)             \
    X(0x21u, USER_CANCEL)    \
    X(0x22u, NO_SUCH_KEY)

#define URDOS_UI_PS_ENUM(code, name) URDOS_UI_PS_##name = (code),
enum { URDOS_UI_PS_TABLE(URDOS_UI_PS_ENUM) };
#undef URDOS_UI_PS_ENUM

/* ---- the termination states and what each puts into the output variables (D.1.1, D.2.1, D.3.1, E.1.1) ------------- */

typedef enum {
    URDOS_UI_END_FINISHED = 1,
    URDOS_UI_END_CANCEL,
    URDOS_UI_END_NO_KEY
} urdos_ui_plugin_end;

/*
 * X(nci, end, status, output): the four tables of termination states whole, 12 rows; `output` the Functional Output's text,
 * NULL for the plug-in's own data (SignedContent, WrappedContent, the plaintext) or none (CP's FINISHED: "-").
 */
#define URDOS_UI_PLUGIN_END_TABLE(X)                                                   \
    X(0x0001u, URDOS_UI_END_FINISHED, URDOS_UI_PS_OK, NULL)                            \
    X(0x0001u, URDOS_UI_END_CANCEL, URDOS_UI_PS_USER_CANCEL, "error:userCancel")       \
    X(0x0001u, URDOS_UI_END_NO_KEY, URDOS_UI_PS_NO_SUCH_KEY, "error:noCert")           \
    X(0x0002u, URDOS_UI_END_FINISHED, URDOS_UI_PS_OK, NULL)                            \
    X(0x0002u, URDOS_UI_END_CANCEL, URDOS_UI_PS_USER_CANCEL, "error:userCancel")       \
    X(0x0002u, URDOS_UI_END_NO_KEY, URDOS_UI_PS_NO_SUCH_KEY, "error:noCert")           \
    X(0x0003u, URDOS_UI_END_FINISHED, URDOS_UI_PS_OK, NULL)                            \
    X(0x0003u, URDOS_UI_END_CANCEL, URDOS_UI_PS_USER_CANCEL, "error:userCancel")       \
    X(0x0003u, URDOS_UI_END_NO_KEY, URDOS_UI_PS_NO_SUCH_KEY, "error:noCert")           \
    X(0x0008u, URDOS_UI_END_FINISHED, URDOS_UI_PS_OK, NULL)                            \
    X(0x0008u, URDOS_UI_END_CANCEL, URDOS_UI_PS_USER_CANCEL, "error:userCancel")       \
    X(0x0008u, URDOS_UI_END_NO_KEY, URDOS_UI_PS_NO_SUCH_KEY, "error:noKey")

/* The row of a plug-in and a state: its status code and output text (NULL: the plug-in's data or none); false: no row. */
bool urdos_ui_plugin_end_of(uint16_t nci, urdos_ui_plugin_end end, uint8_t *status, const char **output);

/* ---- the key identifier types of the plug-ins' arguments (clauses 9.1.2.1.3, 9.1.2.2.3, 9.1.2.3.3, 9.1.4.1.3) ------ */

/*
 * X(type, name, p7, fp, ad, cp): the types each plug-in's first argument takes, 5 rows: '00' no key identifier, '01' the
 * user key hash, '02' a list of trusted key hashes (P7 only), '03' the index of an RSA key (AKI), '04' the index of a secret
 * key (CP only; the secret keys are the triple DES plug-ins', X7, so it never finds one here).
 */
#define URDOS_UI_KEY_ID_TABLE(X)                          \
    X(0x00u, NONE, true, true, true, false)               \
    X(0x01u, USER_KEY_HASH, true, true, true, true)       \
    X(0x02u, TRUSTED_KEY_HASHES, true, false, false, false) \
    X(0x03u, RSA_KEY_INDEX, true, true, true, true)       \
    X(0x04u, SECRET_KEY_INDEX, false, false, false, true)

#define URDOS_UI_KEY_ID_ENUM(type, name, p7, fp, ad, cp) URDOS_UI_KEY_ID_##name = (type),
enum { URDOS_UI_KEY_ID_TABLE(URDOS_UI_KEY_ID_ENUM) };
#undef URDOS_UI_KEY_ID_ENUM

/* Whether plug-in `nci` takes key identifier type `type`. */
bool urdos_ui_key_id_takes(uint16_t nci, uint8_t type);

/* ---- the Options field (clauses 9.1.2.1.3, 9.1.2.2.3): b8 the follow bit, every other bit read in the first octet -------- */

/*
 * X(bit, name, p7, fp): the bits of the first Options octet, 6 rows; P7's six flags, FP's four of them at the same bits
 * (FP's b1, b5, b7 RFU), b7 RFU in both. An RFU bit is ignored.
 */
#define URDOS_UI_OPTION_TABLE(X)                 \
    X(0x01u, CONTENT, true, false)               \
    X(0x02u, KEY_HASH, true, true)               \
    X(0x04u, CERTIFICATE, true, true)            \
    X(0x08u, ICCID, true, true)                  \
    X(0x10u, MESSAGE_DIGEST, true, false)        \
    X(0x20u, KEY_INDEX, true, true)

#define URDOS_UI_OPTION_ENUM(bit, name, p7, fp) URDOS_UI_OPTION_##name = (bit),
enum { URDOS_UI_OPTION_TABLE(URDOS_UI_OPTION_ENUM) };
#undef URDOS_UI_OPTION_ENUM
#define URDOS_UI_OPTION_FOLLOW 0x80u

/* The Options bits plug-in `nci` reads; the others of its first octet are RFU to it. */
uint8_t urdos_ui_options_of(uint16_t nci);

/* ---- D.2.3: SignerInfoType, and the Character encoding scheme of P7 --------------------------------------------------- */

/* X(value, name): D.2.3's enumeration whole, 4 rows ((255) its bound). */
#define URDOS_UI_SIGNER_INFO_TABLE(X) \
    X(1u, SHA_KEY_HASH)               \
    X(5u, CERTIFICATE_URL)            \
    X(128u, ICCID)                    \
    X(129u, AKI)

#define URDOS_UI_SIGNER_INFO_ENUM(value, name) URDOS_UI_SIGNER_INFO_##name = (value),
enum { URDOS_UI_SIGNER_INFO_TABLE(URDOS_UI_SIGNER_INFO_ENUM) };
#undef URDOS_UI_SIGNER_INFO_ENUM

/* Clause 9.1.2.1.3: '04' GSM default (unpacked), '08' UCS2; D.1.2.3's character sets: '03E8' UCS2, '07D0' the GSM default. */
#define URDOS_UI_P7_GSM 0x04u
#define URDOS_UI_P7_UCS2 0x08u
#define URDOS_UI_P7_CHARSET_UCS2 0x03E8u
#define URDOS_UI_P7_CHARSET_GSM 0x07D0u

/* ---- D.1.2.1: the signer's authenticated attributes ------------------------------------------------------------------ */

/*
 * X(name, at, len): the attributes of D.1.2.1's table, 3 rows, by the offset of their OID's value in the 91-octet buffer and
 * its length (RFC 2985 clause 5.3.1 / 5.3.2: pkcs-9-at-contentType {pkcs-9 3}, pkcs-9-at-messageDigest {pkcs-9 4}, and
 * pkcs-9-at-randomNonce {pkcs-9-at 3} = {pkcs-9 25 3}, which the annex calls signerNonce).
 */
#define URDOS_UI_P7_ATTRIBUTE_TABLE(X) \
    X(CONTENT_TYPE, 6u, 9u)            \
    X(SIGNER_NONCE, 32u, 10u)          \
    X(MESSAGE_DIGEST, 58u, 9u)

#define URDOS_UI_P7_ATTRIBUTES 91u
/* "replace B47 to B54 of the buffer with R", "Replace B72 to B91 of the buffer with MD" (from 0 here). */
#define URDOS_UI_P7_NONCE_AT 46u
#define URDOS_UI_P7_NONCE 8u
#define URDOS_UI_P7_DIGEST_AT 71u
/* The buffer with R and MD in place (step 1 and 2 of D.1.2.1). */
void urdos_ui_p7_attributes(const uint8_t nonce[URDOS_UI_P7_NONCE], const uint8_t digest[20], uint8_t out[URDOS_UI_P7_ATTRIBUTES]);

/* ---- D.1.1.1's prompt texts ----------------------------------------------------------------------------------------- */

typedef enum {
    URDOS_UI_PROMPT_INPUT = 1,       /* GET INPUT, digits only, hidden, the PIN lengths as its response length */
    URDOS_UI_PROMPT_SHOW             /* DISPLAY TEXT, high priority, wait for user to clear message */
} urdos_ui_prompt_kind;

/*
 * X(number, text, kind): the table of prompt texts whole, its 9 rows; `text` is its example, the text a card that is not
 * personalised shows, without the attempts left that rows 2 and 5 are "concatenated with".
 */
#define URDOS_UI_PROMPT_TABLE(X)                                    \
    X(1u, "Enter PIN:", URDOS_UI_PROMPT_INPUT)                      \
    X(2u, "Wrong PIN. Attempts left: ", URDOS_UI_PROMPT_SHOW)       \
    X(3u, "PIN blocked", URDOS_UI_PROMPT_SHOW)                      \
    X(4u, "Enter PUK:", URDOS_UI_PROMPT_INPUT)                      \
    X(5u, "Wrong PUK. Attempts left: ", URDOS_UI_PROMPT_SHOW)       \
    X(6u, "PIN terminated", URDOS_UI_PROMPT_SHOW)                   \
    X(7u, "Enter new PIN:", URDOS_UI_PROMPT_INPUT)                  \
    X(8u, "Confirm new PIN:", URDOS_UI_PROMPT_INPUT)                \
    X(9u, "No match. Try again.", URDOS_UI_PROMPT_SHOW)

#define URDOS_UI_PROMPTS 9u
/* The authorisation prompt of D.2.1 and D.3.1 (D.4.1 item 3), the record key of its text beside the nine; none by default. */
#define URDOS_UI_PROMPT_AUTHORISATION 0x10u

/* Row `number`'s example text and kind; false for a number the table does not have. */
bool urdos_ui_prompt_of(uint8_t number, const char **text, urdos_ui_prompt_kind *kind);

/* ---- what personalisation gives the plug-ins (D.4.1, E.3.1, E.3.2) ---------------------------------------------------- */

/*
 * The plug-ins' store: the transparent platform file URDOS_PLATFORM_FILE_UI_PLUGINS: a head of the settings, then
 * URDOS_UI_PLUGIN_PINS records of a PIN and its PUK, then URDOS_UI_PLUGIN_KEYS records of an RSA key, each at a fixed
 * place, so that a retry counter is written alone. 'FF' octets: nothing there. The prompt texts are records of the item
 * '7036' (URDOS_UI_REC_PLUG_IN_TEXT, urdos_ui_data_put).
 */
#define URDOS_UI_PLUGIN_PINS 4u
#define URDOS_UI_PLUGIN_KEYS 4u
/* E.3.2 item 4: "PIN lengths between 4 and 8 digits shall be supported"; a PUK the same. */
#define URDOS_UI_PIN_MIN 4u
#define URDOS_UI_PIN_MAX 8u
#define URDOS_UI_PLUGIN_NO_PIN 0xFFu
/* The trusted CA key hashes and the certificate URLs one key keeps (D.4.1 items 5 and 6). */
#define URDOS_UI_KEY_CA_HASHES 4u
#define URDOS_UI_KEY_URLS_OCTETS 128u
#define URDOS_UI_KEY_HASH 20u

/* Key diversification (clause 9.1.1.3): what a key may be used for, by plug-in. */
#define URDOS_UI_KEY_USE_P7 0x01u
#define URDOS_UI_KEY_USE_FP 0x02u
#define URDOS_UI_KEY_USE_AD 0x04u

#define URDOS_UI_PLUGIN_HEAD 8u
#define URDOS_UI_PIN_RECORD 24u
#define URDOS_UI_KEY_RECORD (107u + URDOS_UI_KEY_URLS_OCTETS + 5u * 128u)
#define URDOS_UI_PLUGIN_FILE_OCTETS (URDOS_UI_PLUGIN_HEAD + URDOS_UI_PLUGIN_PINS * URDOS_UI_PIN_RECORD + URDOS_UI_PLUGIN_KEYS * URDOS_UI_KEY_RECORD)

typedef struct {
    /* E.3.1 item 6: "Minimum and maximum PIN lengths ... shared by all PINs" (4 to 8). */
    uint8_t pin_min;
    uint8_t pin_max;
    /* D.4.1 item 2: the "Authorisation request" of FP and AD and its confirmation, on or off. */
    bool authorisation;
    /* D.4.1 item 4: the octets of the authorisation value shown, 4, 8, 12 or 16. */
    uint8_t authorisation_octets;
} urdos_ui_plugin_settings;

typedef struct {
    uint8_t len;                     /* 4 to 8 digits, '0' to '9' (GSM default) */
    uint8_t value[URDOS_UI_PIN_MAX];
    uint8_t tries;                   /* E.3.1 item 1: attempts before blocking, 1 to 15 */
    uint8_t tries_left;
    bool has_puk;                    /* "PUK functionality is an optional feature" (D.1.1.1) */
    uint8_t puk_len;
    uint8_t puk[URDOS_UI_PIN_MAX];
    uint8_t puk_tries;
    uint8_t puk_tries_left;
    bool terminated;                 /* E.3.2 item 6: unrecoverable */
} urdos_ui_plugin_pin;

typedef struct {
    uint8_t index;                   /* the AKI */
    uint8_t usage;                   /* URDOS_UI_KEY_USE_* */
    uint8_t pin;                     /* its PIN's record, or URDOS_UI_PLUGIN_NO_PIN (E.3.2 item 1) */
    uint8_t half;                    /* the CRT components' length: the modulus is 2 * half octets, 128 to 256 */
    uint8_t key_hash[URDOS_UI_KEY_HASH];
    uint8_t ca_count;
    uint8_t ca_hashes[URDOS_UI_KEY_CA_HASHES][URDOS_UI_KEY_HASH];
    uint8_t urls_len;                /* the URLs, each its length and its octets */
    uint8_t urls[URDOS_UI_KEY_URLS_OCTETS];
} urdos_ui_plugin_key;

typedef enum {
    URDOS_UI_PLUGIN_STORE_OK = 0,
    URDOS_UI_PLUGIN_STORE_BAD,       /* a value out of its bounds, a key whose usage joins decryption and signature, a CRT key not whole */
    URDOS_UI_PLUGIN_STORE_FAILED     /* no platform, the platform refused, or the crypto arena had no room to check the key */
} urdos_ui_plugin_store;

/* Personalisation, inside the caller's transaction. */
urdos_ui_plugin_store urdos_ui_plugin_settings_put(struct urdos_card *card, const urdos_ui_plugin_settings *settings);
urdos_ui_plugin_store urdos_ui_plugin_pin_put(struct urdos_card *card, uint8_t slot, const urdos_ui_plugin_pin *pin);
/*
 * A key and its CRT components (p, q, q^-1 mod p, d mod (p - 1), d mod (q - 1), `half` octets each, urdos/crypto.h): held
 * to the library's check before it is kept. Decryption (AD) and signature (P7, FP) are not given one key (clause
 * 9.1.1.3).
 */
urdos_ui_plugin_store urdos_ui_plugin_key_put(struct urdos_card *card, uint8_t slot, const urdos_ui_plugin_key *key, const uint8_t *crt);
bool urdos_ui_plugin_settings_get(struct urdos_card *card, urdos_ui_plugin_settings *settings);
bool urdos_ui_plugin_pin_get(struct urdos_card *card, uint8_t slot, urdos_ui_plugin_pin *pin);
bool urdos_ui_plugin_key_get(struct urdos_card *card, uint8_t slot, urdos_ui_plugin_key *key);

/* ---- the machine's side (core/src/usat_machine.c) --------------------------------------------------------------------- */

/* The arguments one Execute Native Command hands a plug-in, rendered once at its start (clause 7.7). */
#define URDOS_UI_PLUGIN_ARGS_MAX 300u
/* The largest Functional Output: what the temporary area can hold of one variable (urdos/usat_machine.h). */
#define URDOS_UI_PLUGIN_OUT_MAX 508u

typedef enum {
    URDOS_UI_PLUGIN_ISSUED = 1,      /* a command of the plug-in is in the proactive slot */
    URDOS_UI_PLUGIN_AGAIN,           /* nothing issued; its next turn goes on */
    URDOS_UI_PLUGIN_DONE             /* it ended: `*code` the error code of the byte code (0: "No error") */
} urdos_ui_plugin_step;

/*
 * The Execute Native Command TLV at `at` of the page for an NCI of the build: its Input List rendered, the plug-in started.
 * The error code: 0 (started: the machine's next turns are the plug-in's), '6F01', '6F02', '6F03', '6F05', '6F0C'.
 */
uint16_t urdos_ui_plugin_start(struct urdos_card *card, uint16_t at);
urdos_ui_plugin_step urdos_ui_plugin_turn(struct urdos_card *card, uint16_t *code);
/* The TERMINAL RESPONSE of the plug-in's command: its general result and what it carries. */
void urdos_ui_plugin_outcome(struct urdos_card *card, uint8_t gr, const uint8_t *response, uint16_t len);
/* Everything of the plug-in that ran forgotten, its PIN entries wiped (E.3.2 item 5). */
void urdos_ui_plugin_clear(struct urdos_card *card);

#endif
