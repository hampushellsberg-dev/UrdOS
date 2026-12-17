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
 * UrdOS: the USAT Interpreter's store and its side of the transmission protocol (3GPP TS 31.114 v8.0.0 clauses 5
 * and 6): the Configuration Sets of Table 5.2 with their keys, the bearer specific data of Table 5.3 and the other
 * data the administration commands keep, in the platform items '7034' to '7037'; the receiver of the TAR range 'B2
 * 00 00' to 'B2 00 FF' (Table 5.1) over core/src/ota.c's urdos_ota_range_receiver; the GO messages of clause 5.5 in
 * the states of Tables 5.5 and 5.6; the ADM Request of clause 6.1 with its 13 commands and the ADM Response of 6.2.
 *
 * The receiver is listed in urdos-host (not its echo variant) and the Pico 2's every-option build
 * (urdos_ota_range_receivers), and writes nothing to the store until it is personalised or administered.
 */
#ifndef URDOS_USAT_ADMIN_H
#define URDOS_USAT_ADMIN_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/ota.h"
#include "urdos/usat_interp.h"

struct urdos_card;
struct urdos_platform;

/* ---- the records of an item ---------------------------------------------------------------------------------------- */

/* The kinds of record, each in one item. */
typedef enum {
    URDOS_UI_REC_CONFIG = 1,     /* UI_CONFIGS: key the TAR's low octet; value Table 5.2's record */
    URDOS_UI_REC_KEY,            /* UI_KEYS: key the TAR's low octet, 0 (KIc) or 1 (KID), the index; value the key */
    URDOS_UI_REC_VARIABLE,       /* UI_DATA: key the variable ID '14' to '28'; value its Inline Value UI-TLV */
    URDOS_UI_REC_BEARER,         /* UI_DATA: key the data set index; value the type of bearer, a presence octet, '0B' */
    URDOS_UI_REC_WAIT_TEXT,      /* UI_DATA: no key; value the Inline Value UI-TLV of clause 6.1.2.9 */
    URDOS_UI_REC_MENU_TITLE,     /* UI_DATA: no key; value the Inline Value UI-TLV, then the Icon Identifier UI-TLV if given */
    URDOS_UI_REC_MENU_TEXT,      /* UI_DATA: key the page identification; value its Inline Value UI-TLV */
    URDOS_UI_REC_EVENT,          /* UI_DATA: key the event identifier; value the page identification */
    URDOS_UI_REC_PLUG_IN,        /* UI_DATA: key the NCI; value the Plug-in Installation Data UI-TLV's value */
    URDOS_UI_REC_PAGE,           /* UI_PAGES: key the page identification; value the access attribute, the link, the Page UI-TLV */
    /*
     * TS 31.113 v8.0.0, personalised by urdos_ui_data_put, never by an ADM command: a permanent variable (clause 6.1.2:
     * key the service ID and the variable ID, value the type and the content), an end user variable ('29', '2A', clause
     * 6.1.1.3: key the ID, value its Inline Value UI-TLV), the system terminal response handler configuration's modifiers
     * over Table 4.1 (clause 4.3.2: no key, value the modifier TLVs), the text of a system action (clause 4.3.2: key the
     * action ID, value an Inline Value TLV), the error message of an error code (clause 12.2: key the code's two octets,
     * value an Inline Value TLV), the issuer identification '07' (clause 6.1.1.1: no key, value the <host>).
     */
    URDOS_UI_REC_PERMANENT,
    URDOS_UI_REC_USER,
    URDOS_UI_REC_SYSTEM_TRH,
    URDOS_UI_REC_ACTION_TEXT,
    URDOS_UI_REC_ERROR_TEXT,
    URDOS_UI_REC_ISSUER_URL,
    /*
     * A prompt text of the plug-ins (TS 31.113 v8.0.0 D.1.1.1's table, D.4.1 item 3, E.3.1 items 3 and 4;
     * urdos/usat_plugin.h): key the prompt's number 1 to 9 or URDOS_UI_PROMPT_AUTHORISATION, or '01' and
     * a PIN's record for that PIN's own "Enter PIN" prompt (E.3.2 item 2); value an Inline Value TLV.
     */
    URDOS_UI_REC_PLUG_IN_TEXT
} urdos_ui_record_kind;

#define URDOS_UI_ITEM_VERSION 0x01u

/* A record found: where its value is in the buffer and how long it is, and where the record starts. */
typedef struct {
    uint8_t kind;
    const uint8_t *key;
    uint8_t key_len;
    uint16_t value_at;
    uint16_t value_len;
    uint16_t record_at;
    uint16_t octets;
} urdos_ui_record;

/*
 * The records of an item's octets (`buf[0..len)`, the version octet first). next: the record at `*at` (start at 1); false at
 * the end or at octets that do not hold a whole record. find: the record of the kind and key. put: that record replaced or
 * added, false and nothing changed when it would pass `cap`. remove: false when there was none.
 */
bool urdos_ui_records_sound(const uint8_t *buf, uint16_t len);
bool urdos_ui_record_next(const uint8_t *buf, uint16_t len, uint16_t *at, urdos_ui_record *out);
bool urdos_ui_record_find(const uint8_t *buf, uint16_t len, uint8_t kind, const uint8_t *key, uint8_t key_len, urdos_ui_record *out);
bool urdos_ui_record_put(uint8_t *buf, uint16_t *len, uint16_t cap, uint8_t kind, const uint8_t *key, uint8_t key_len,
                         const uint8_t *value, uint16_t value_len);
bool urdos_ui_record_remove(uint8_t *buf, uint16_t *len, uint8_t kind, const uint8_t *key, uint8_t key_len);
/* A record whose value is `head` then `value`, for a value that comes in two places. */
bool urdos_ui_record_put_parts(uint8_t *buf, uint16_t *len, uint16_t cap, uint8_t kind, const uint8_t *key, uint8_t key_len,
                               const uint8_t *head, uint16_t head_len, const uint8_t *value, uint16_t value_len);

/* ---- the items ----------------------------------------------------------------------------------------------------- */

typedef enum {
    URDOS_UI_ITEM_CONFIGS = 0,
    URDOS_UI_ITEM_KEYS,
    URDOS_UI_ITEM_DATA,
    URDOS_UI_ITEM_PAGES
} urdos_ui_item;

typedef enum {
    URDOS_UI_STORE_OK = 0,
    /* The record does not fit the item's most, or the platform has no room for it: nothing changed. */
    URDOS_UI_STORE_FULL,
    /* The platform could not write (its transaction is doomed), or an item read back does not hold its records. */
    URDOS_UI_STORE_FAILED
} urdos_ui_store_result;

/*
 * An item into its RAM (`ui_keys` for the keys, `ui_item` for the others): false for no platform or an item damaged; an
 * item not there reads as the version octet alone. Its length in `*len`.
 */
bool urdos_ui_item_load(struct urdos_card *card, urdos_ui_item item, uint8_t **buf, uint16_t *len);
/* The item written back whole, inside the transaction; one of no records is removed (the default image keeps none). */
urdos_ui_store_result urdos_ui_item_save(struct urdos_card *card, urdos_ui_item item, const uint8_t *buf, uint16_t len);
/*
 * The octets an item of `len` can still grow by, for the additional information of "Not enough memory" (TS 31.114 v8.0.0
 * clause 6.3): within its most, and what the platform can still promise its own file system (urdos_platform_fits).
 */
uint16_t urdos_ui_item_room(struct urdos_card *card, urdos_ui_item item, uint16_t len);

/* ---- configurations ------------------------------------------------------------------------------------------------ */

/* A configuration as Table 5.2 gives it (the keys apart). */
typedef struct {
    uint8_t tar;                      /* the low octet of 'B2 00 xx' */
    uint8_t counter_terminated[5];
    uint8_t counter_originated[5];
    bool originated;                  /* '05' given */
    uint8_t originated_security[4];   /* SPI1, SPI2, KIc, KID */
    uint8_t terminated_count;
    uint8_t terminated[URDOS_UI_TERMINATED_ENTRIES_MAX][3]; /* SPI1, KIc (low nibble), KID (low nibble) */
    uint8_t usat_commands[URDOS_UI_COMMAND_LIST_MAX];
    uint8_t byte_codes[URDOS_UI_BYTE_CODE_LIST_MAX];
    uint8_t adm_commands[2];
    uint8_t modifiable_configs[4];
    uint8_t modifiable_bearers[32];
    bool linked;
    uint8_t linked_pull_tar;
    bool bearer;
    uint8_t bearer_index;
} urdos_ui_config;

/*
 * A configuration made by Modify Configuration Data: both counters '00 00 00 00 31', so
 * that the first message the card sends carries '00 00 00 00 32' (clause 5.2) and the Security Node's first one passes in
 * modes '10' and '11'; no keys, empty lists, no linked Pull TAR and no bearer reference.
 */
void urdos_ui_config_new(urdos_ui_config *config, uint8_t tar);
void urdos_ui_config_encode(const urdos_ui_config *config, uint8_t out[URDOS_UI_CONFIG_OCTETS]);
bool urdos_ui_config_decode(const uint8_t *in, uint16_t len, urdos_ui_config *config);
/* The configuration of 'B2 00 tar' from the store; false when there is none. */
bool urdos_ui_config_get(struct urdos_card *card, uint8_t tar, urdos_ui_config *config);
/* Written whole, made when there is none (URDOS_UI_STORE_FULL past URDOS_UI_CONFIGS_MAX or the item's room). */
urdos_ui_store_result urdos_ui_config_put(struct urdos_card *card, const urdos_ui_config *config);

/* A key of a configuration: `kid` false for KIc. False when there is none; the length 16, 24 or 32. */
bool urdos_ui_key_get(struct urdos_card *card, uint8_t tar, bool kid, uint8_t index, uint8_t *out, uint8_t *len);
urdos_ui_store_result urdos_ui_key_put(struct urdos_card *card, uint8_t tar, bool kid, uint8_t index, const uint8_t *key, uint8_t len);

/*
 * A bearer specific data set (Table 5.3; the SMS bearer's '0B' of clause 6.1.2.11.4), made when there is none. The
 * Administration Configurations and the first bearer data sets are personalised by these functions and by
 * urdos_ui_config_put, never by an ADM command.
 */
typedef struct {
    uint8_t type;
    bool sms;                                  /* '0B' given */
    uint8_t sms_access[URDOS_UI_SMS_ACCESS_OCTETS];
} urdos_ui_bearer;
bool urdos_ui_bearer_get(struct urdos_card *card, uint8_t index, urdos_ui_bearer *bearer);
urdos_ui_store_result urdos_ui_bearer_put(struct urdos_card *card, uint8_t index, const urdos_ui_bearer *bearer);
/*
 * A record of the item '7036' written by personalisation: one of URDOS_UI_REC_USER to URDOS_UI_REC_PLUG_IN_TEXT,
 * inside the caller's transaction. URDOS_UI_STORE_FULL for another kind or when it does not fit.
 */
urdos_ui_store_result urdos_ui_data_put(struct urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, const uint8_t *value,
                                        uint16_t len);

/* ---- the receiver and the GO messages ------------------------------------------------------------------------------ */

/* The interpreter's receiver of 'B2 00 00' to 'B2 00 FF' (core/src/usat_admin.c), for a build's urdos_ota_range_receivers. */
extern const urdos_ota_range_receiver urdos_ui_receiver;

/* The state Tables 5.5 and 5.6 read: the interpreter's own, or "another running application" while it is idle. */
urdos_ui_state urdos_ui_state_now(const struct urdos_card *card);

/*
 * What became of the last GO message the receiver took (for the tests and a port's display): why it was dropped, or how
 * Table 5.5 or 5.6 handled it.
 */
typedef enum {
    URDOS_UI_GO_NONE = 0,
    URDOS_UI_GO_MALFORMED,          /* not one BER-TLV, a UI-TLV missing, out of order or malformed, padding (clause 4) */
    URDOS_UI_GO_WRONG_MODE,         /* a tag that does not match the access mode, or a UIO tag (clause 5.5) */
    URDOS_UI_GO_NOT_WAITING,        /* a GO Pull Response with no wait state or another RequestID (clause 5.5.1.2) */
    URDOS_UI_GO_ADM_DISCARDED,      /* Table 5.6: discarded without indicating an error */
    URDOS_UI_GO_ADM_EXECUTED,       /* Table 5.6: executed, its ADM Response in the outbox */
    URDOS_UI_GO_PULL_RESPONSE,      /* a GO Pull Response taken (the page goes to the machine) */
    URDOS_UI_GO_PUSH                /* a GO Push taken, handled as urdos_ui_session's last_push says */
} urdos_ui_go_outcome;

/*
 * The reverse Proof of Receipt (TS 31.114 v8.0.0 clause 5.2): true when a Response Packet came for the last UIO message that
 * asked for one and passed its checks (urdos_ota_check_response), its status code (TS 102 225 v19 Table 5) out.
 */
bool urdos_ui_last_por(const struct urdos_card *card, uint8_t *status);

/* The last outcome and, for a push, Table 5.5's handling; RAM of the card session in urdos_ota (not restored: a mark). */
urdos_ui_go_outcome urdos_ui_last_outcome(const struct urdos_card *card, urdos_ui_push_handling *push);

/*
 * An application message of the interpreter's receiver (TS 31.114 v8.0.0 clause 5.5): `mode` the access mode of the
 * packet's TAR, `tar` its low octet. The receiver's `process` calls it; the tests call it directly as well.
 */
urdos_ui_go_outcome urdos_ui_take_message(struct urdos_card *card, urdos_ui_mode mode, uint8_t tar, const uint8_t *message, uint16_t len);

/*
 * The ADM Request UI-TLV of clause 6.1 (tag and all) under the Administration Configuration of 'B2 00 tar': its commands
 * in order until one fails (clause 6.2), each ADM Result into `out` (the ADM Response UI-TLV '61', clause 6.2.1); its
 * length, 0 when nothing could be written. The tests call it directly.
 */
uint16_t urdos_ui_adm_request(struct urdos_card *card, const urdos_ui_config *admin, const uint8_t *request, uint16_t len, uint8_t *out,
                              uint16_t cap);

#endif
