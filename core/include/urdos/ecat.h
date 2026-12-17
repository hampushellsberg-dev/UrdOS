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
 * UrdOS: eCAT, the encapsulated CAT of TS 102 223 v18.3 (classes "u" and "x": clauses 4.17, 6.4.42, 6.4.43, 6.6.42,
 * 6.6.43, 6.8.0, 6.8.27 to 6.8.30, 7.5.20, 7.9, 8.94 to 8.102, Annex U), and its secure channel, ETSI TS 102 484 v11.2
 * clause 12. The card's side of it is a toolkit application of the build, urdos_ecat_application (core/src/ecat.c): it
 * asks for the Profile Container events, gives an eCAT client an identity '31' to '3F', takes its Envelope Containers,
 * carries COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL for it, and sets the secure channel up and down with the
 * Master and Connection SA steps of urdos/sc484.h.
 */
#ifndef URDOS_ECAT_H
#define URDOS_ECAT_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/sc484.h"
#include "urdos/sw.h"

/* The toolkit application's identifier: the owner of its proactive commands (urdos/toolkit.h). */
#define URDOS_ECAT_OWNER 0xECu
/* The eCAT clients the card talks to at once: "any number" (TS 102 484 v11.2 clause 5.2); two here. */
#define URDOS_ECAT_CLIENTS 2u
#define URDOS_ECAT_NAME_MAX 32u
#define URDOS_ECAT_PROFILE_MAX 64u
/* An encapsulated command the card carries: what the proactive slot holds, less the container's own objects. */
#define URDOS_ECAT_COMMAND_MAX 160u

/* TS 101 220 v19 Table 7.23 (pages 19 to 21), the COMPREHENSION-TLV tags of eCAT, bits 1 to 7: X(tag, name). */
#define URDOS_ECAT_TAG_TABLE(X)          \
    X(0x0Eu, CLIENT_PROFILE)             \
    X(0x0Fu, CLIENT_IDENTITY)            \
    X(0x10u, ENVELOPE_TYPE)              \
    X(0x11u, CALL_CONTROL_RESULT)        \
    X(0x12u, SERVICE_LIST)               \
    X(0x21u, SEQUENCE)                   \
    X(0x22u, ENCRYPTED)                  \
    X(0x23u, SA_TEMPLATE)                \
    X(0x60u, MAC)
enum {
#define URDOS_ECAT_TAG_ENUM(tag, name) URDOS_ECAT_TAG_##name = (tag),
    URDOS_ECAT_TAG_TABLE(URDOS_ECAT_TAG_ENUM)
#undef URDOS_ECAT_TAG_ENUM
    URDOS_ECAT_TAG_NONE = 0
};

/* TS 102 223 v18.3 clause 8.6 (page 155): the qualifier of ENCAPSULATED SESSION CONTROL, whole: X(value, name). */
#define URDOS_ECAT_SESSION_CONTROL_TABLE(X) \
    X(0x00u, END_SESSION)                   \
    X(0x01u, MASTER_SA)                     \
    X(0x02u, CONNECTION_SA)                 \
    X(0x03u, SECURE_CHANNEL_START)          \
    X(0x04u, CLOSE_SA)

/* Clause 8.98 (page 201): the command type indicator of the eCAT sequence number, whole: X(value, name). */
#define URDOS_ECAT_INDICATOR_TABLE(X)    \
    X(0x00u, COMMAND_CONTAINER)          \
    X(0x01u, TERMINAL_RESPONSE)          \
    X(0x02u, ENVELOPE)                   \
    X(0x03u, ENVELOPE_RESPONSE)

/* Clause 9.4 (page 208), clause 8.25 and the TERMINAL PROFILE bits of clause 5.2 (pages 33 and 34) eCAT rests on. */
#define URDOS_ECAT_COMMAND_CONTAINER 0x72u
#define URDOS_ECAT_SESSION_CONTROL 0x73u
#define URDOS_ECAT_EVENT_PROFILE_CONTAINER 0x19u
#define URDOS_ECAT_EVENT_SECURED_PROFILE_CONTAINER 0x1Bu
#define URDOS_ECAT_ENVELOPE_CONTAINER 0xDEu
#define URDOS_ECAT_PROFILE_BYTE_U 31u /* b8: class "u" */
#define URDOS_ECAT_PROFILE_BIT_U 8u
#define URDOS_ECAT_PROFILE_BYTE_X 32u /* b6: class "x"; b7: CAT service list for eCAT client */
#define URDOS_ECAT_PROFILE_BIT_X 6u
#define URDOS_ECAT_PROFILE_BIT_LIST 7u
/* Clause 8.7: eCAT client identifiers '31' to '3F'. */
#define URDOS_ECAT_DEVICE_FIRST 0x31u
#define URDOS_ECAT_DEVICE_LAST 0x3Fu
/* Clause 8.98: the counter is 22 bits. */
#define URDOS_ECAT_COUNTER_MAX 0x3FFFFFu

/* Where an eCAT client's secure channel stands (TS 102 484 v11.2 clauses 12.2 to 12.5). */
typedef enum {
    URDOS_ECAT_PLAIN = 0,
    URDOS_ECAT_WANTED,          /* asked by a Secured Profile Container: request Master SA setup is owed */
    URDOS_ECAT_MASTER_ASKED,
    URDOS_ECAT_CONNECTION_DUE,
    URDOS_ECAT_CONNECTION_ASKED,
    URDOS_ECAT_START_DUE,
    URDOS_ECAT_START_ASKED,
    URDOS_ECAT_PROFILE_AWAITED, /* "the first command once the secure channel is established shall be a secured Encapsulated Profile" */
    URDOS_ECAT_ACTIVE,
    URDOS_ECAT_CLOSE_DUE,
    URDOS_ECAT_CLOSE_ASKED
} urdos_ecat_secure;

typedef struct {
    uint8_t id;          /* '31' to '3F'; 0: no encapsulated command session */
    uint8_t secure;      /* urdos_ecat_secure */
    bool end_due;        /* ENCAPSULATED SESSION CONTROL "end encapsulated command session" is owed */
    bool end_asked;
    uint8_t name_len;
    uint8_t name[URDOS_ECAT_NAME_MAX];
    uint8_t profile_len;
    uint8_t profile[URDOS_ECAT_PROFILE_MAX];
    /* The key of TS 102 484 v11.2 clause 12.2, its limits, the agreement of clause 12.3. */
    uint8_t key;
    uint8_t limits[URDOS_SC484_LIMITS_LEN];
    uint32_t connections;
    uint64_t transactions;
    urdos_sc484_agreement a;
    /* Clause 8.98: "two separate counters, one for commands and one for envelopes/profile container events". */
    uint32_t commands;
    uint32_t envelopes;
    /* The encapsulated command waiting for the slot, and the last one's terminal response (its objects). */
    bool command_due;
    bool command_asked;
    uint8_t number;
    uint8_t command_len;
    uint8_t command[URDOS_ECAT_COMMAND_MAX];
    bool answered;
    uint8_t answer_len;
    uint8_t answer[URDOS_ECAT_COMMAND_MAX];
} urdos_ecat_client;

typedef struct urdos_ecat {
    urdos_ecat_client client[URDOS_ECAT_CLIENTS];
    uint8_t asked; /* the client whose command is in the proactive slot, URDOS_ECAT_CLIENTS for none */
} urdos_ecat;

struct urdos_card;
struct urdos_toolkit_application;

/* The toolkit application (in the build's list of urdos/toolkit.h when the card offers eCAT). */
extern const struct urdos_toolkit_application urdos_ecat_application;

/*
 * The client is a build option (meson ecat, the Pico 2's CMake URDOS_ECAT), off in the release.
 * Its RAM (urdos_ecat above) is the port's, given after urdos_card_init by urdos_ecat_attach
 * (cleared there; NULL takes it back). Without it the client refuses to start: urdos_ecat_refused
 * gives the reason (NULL: none), it is not active, takes no ENVELOPE and has no client.
 */
#define URDOS_ECAT_NO_MEMORY "the eCAT client has no memory: the port gives it only in a build with the option ecat"
void urdos_ecat_attach(struct urdos_card *card, urdos_ecat *place);
const char *urdos_ecat_refused(const struct urdos_card *card);
/* A new card session, and a new CAT session of the terminal: every encapsulated command session ends (clause 7.5.20.1). */
void urdos_ecat_clear(struct urdos_card *card);
/* Whether the ENVELOPE of this tag and value is eCAT's: an Envelope Container, or an Event download of a Profile Container. */
bool urdos_ecat_takes(const struct urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len);
/* ENVELOPE (EVENT DOWNLOAD - Profile Container) and ENVELOPE (ENVELOPE CONTAINER): the value after the BER-TLV's length. */
urdos_sw urdos_ecat_envelope(struct urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *response, uint16_t *response_len);
/*
 * An encapsulated command for eCAT client `id`: its type, qualifier, destination (the encapsulated device identities'),
 * and objects; it goes out in a COMMAND CONTAINER, secured when the client's channel is (clause 6.6.42). False when the
 * client has no session, a command already waits, or it does not fit.
 */
bool urdos_ecat_command(struct urdos_card *card, uint8_t id, uint8_t type, uint8_t qualifier, uint8_t destination,
                        const uint8_t *objects, uint8_t len);
/* The encapsulated terminal response to the last such command, its objects from the encapsulated command details on. */
bool urdos_ecat_answer(const struct urdos_card *card, uint8_t id, const uint8_t **objects, uint8_t *len);
/* The UICC ends the client's session (ENCAPSULATED SESSION CONTROL '00'; its secure channel terminated first). */
bool urdos_ecat_end(struct urdos_card *card, uint8_t id);

/* The secured data of clause 8.99 and 8.100, for the tests' clients as for the card: AES-128 CBC and CMAC by the agreement. */
bool urdos_ecat_mac(const urdos_sc484_agreement *a, const uint8_t *data, uint16_t len, uint8_t mac[URDOS_SC484_CHECKSUM]);
/* The TLVs in `plain` padded with '00' to the block and encrypted; false when they do not fit. */
bool urdos_ecat_encrypt(const urdos_sc484_agreement *a, const uint8_t *plain, uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len);
bool urdos_ecat_decrypt(const urdos_sc484_agreement *a, const uint8_t *data, uint16_t len, uint8_t *out, uint16_t *out_len);

#endif
