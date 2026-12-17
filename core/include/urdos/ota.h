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
 * UrdOS: the secured packets of SMS-PP data download (TS 31.111 v19.4 clause 7.1.1, TS 31.115 v19 clause 4, TS 102 225
 * v19): a command packet in an SMS-DELIVER, the checks of its receiving entity, the response packet, and the Proof of
 * Receipt in the envelope's answer or by SEND SHORT MESSAGE.
 *
 * The receiving applications of a build are C code in a list, as the toolkit applications
 * are: each names its TAR and brings its minimum security level, its key sets by key version
 * and the counter of each (TS 102 225 v19 Annex A). The list is empty in the default image.
 */
#ifndef URDOS_OTA_H
#define URDOS_OTA_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/sw.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_plugin.h"

struct urdos_card;

#define URDOS_OTA_COUNTER 5u
#define URDOS_OTA_KEY_MAX 32u
/* The 8-bit user data of one short message (TS 23.038 v19 clause 4): 140 octets. */
#define URDOS_OTA_SM_MAX 140u
/*
 * A Response Packet in concatenated SMS (TS 31.115 v19 clause 4.5): at most this many SMs, the first with
 * 132 octets of it after the UDH '07 00 03 rr nn 01 71 00', each next with 134 after '05 00 03 rr nn ss';
 * with the '02 71 00' its checksum is computed over, a Response Packet of at most 3 + 132 + 3 x 134 octets.
 */
#define URDOS_OTA_POR_SEGMENTS_MAX 4u
#define URDOS_OTA_POR_FIRST 132u
#define URDOS_OTA_POR_NEXT 134u
#define URDOS_OTA_RESPONSE_MAX (3u + URDOS_OTA_POR_FIRST + (URDOS_OTA_POR_SEGMENTS_MAX - 1u) * URDOS_OTA_POR_NEXT)
/* The most additional response data a Response Packet carries: less its 16 octets before the RC/CC/DS. */
#define URDOS_OTA_ANSWER_MAX (URDOS_OTA_RESPONSE_MAX - 16u)
/* A233: the most additional response data a Proof of Receipt that waits for a PUSH's answer keeps. */
#define URDOS_OTA_PUSH_ANSWER_MAX 128u
/* The SMS TPDU of one SMS-SUBMIT: first octet, TP-MR, TP-DA, TP-PID, TP-DCS, a TP-VP of one octet, TP-UDL and the data. */
#define URDOS_OTA_SUBMIT_MAX (7u + 12u + URDOS_OTA_SM_MAX)
/*
 * The proactive commands one secured packet's script asks for (TS 102 226 v19 clauses 5.2.1.2 and 5.2.1.3): at
 * most this many, its Proof of Receipt's SEND SHORT MESSAGE besides them; an action's objects at most what the
 * slot holds besides its template and the two objects the card writes (URDOS_PROACTIVE_MAX 255 - 3 - 5 - 4).
 */
#define URDOS_OTA_OWED_MAX 4u
#define URDOS_OTA_ACTION_MAX 243u
/* The SMS-SUBMIT of the Proof of Receipt goes after the last action (no early response). */
#define URDOS_OTA_SUBMIT_LAST 0xFFu
/*
 * A Command Packet in concatenated SMS (TS 31.115 v19 clause 4.3; TS 23.040 v19 clauses 9.2.3.24.1,
 * 9.2.3.24.8): at most this many segments, each at most the TP-UD after the shortest concatenated UDH
 * (140 - 6). Five: "The total internal allocated size for incoming OTA messages, that contain administration
 * commands, SHALL be at least 512 bytes" (OMA SCWS V1.2.1 clause 14.3.1) read as the secured data; four
 * segments hold 510 octets of it behind a CC of 8, five hold 644 (tests/ota_reference.py CATFULL).
 */
#define URDOS_OTA_SEGMENTS_MAX 5u
#define URDOS_OTA_SEGMENT_MAX 134u
#define URDOS_OTA_PACKET_MAX (URDOS_OTA_SEGMENTS_MAX * URDOS_OTA_SEGMENT_MAX)
/*
 * Row A210: a USSD Message of a concatenated one is up to 156 octets (TS 31.115 v19 clause 6 and Annex A: a USSD
 * String of 160 octets, its PFI and CCF before the UM), so a place of the slot holds that much; the whole stays
 * within URDOS_OTA_PACKET_MAX (a longer one is not taken, as a message of more segments than the slot holds).
 */
#define URDOS_OTA_SLOT_PLACE 156u
/*
 * A157, A210, A235, A237: the COMPREHENSION-TLV list a toolkit applet is triggered with for a formatted message
 * (TS 31.130 v19.2.0 clause 6.2): its Device Identities, Address, the SMS TPDU of the whole (TP-OA of 12 octets,
 * the UDH '02 70 00' and URDOS_OTA_PACKET_MAX octets of the Command Packet), the AID of an ADF; or a Cell
 * Broadcast page or a USSD String of the whole. The runtime's EnvelopeHandler (TS 102 241 v18.1) holds as much.
 */
#define URDOS_OTA_APPLET_LIST_MAX (URDOS_OTA_PACKET_MAX + 72u)
/*
 * Row A237: an unformatted Cell Broadcast message has up to 15 pages (TS 23.041 v19.4 clause 9.4.1.2.4: the total number
 * of pages in four bits, "The coding starts at 0001"), 82 user octets each (clause 9.4.1.2.5; 88 less the 6 of the header),
 * linked for the applets of EVENT_UNFORMATTED_SMS_CB (TS 31.130 v19.2.0 clause 6.2) in a place of its own: the pages at
 * their numbers behind room for the head of the list (Device Identities, the Cell Broadcast page tag, a length of three
 * octets and the last page's header), which is written there when the last page comes, so that the list is built in place.
 * The card links as many pages as the list the runtime's EnvelopeHandler holds (URDOS_OTA_APPLET_LIST_MAX: 8 pages, 670
 * octets); a message of more is not taken, as a message of more segments than the slot holds (register UX-49). A Command
 * Packet over Cell Broadcast stays within the slot of URDOS_OTA_SEGMENTS_MAX pages.
 */
#define URDOS_OTA_CB_PAGES_TS 15u
#define URDOS_OTA_CB_USER 82u
#define URDOS_OTA_CB_LIST_HEAD (4u + 1u + 3u + 6u)
#define URDOS_OTA_CB_PAGES_HELD ((URDOS_OTA_APPLET_LIST_MAX - URDOS_OTA_CB_LIST_HEAD) / URDOS_OTA_CB_USER)
#define URDOS_OTA_CB_PAGES_MAX (URDOS_OTA_CB_PAGES_HELD < URDOS_OTA_CB_PAGES_TS ? URDOS_OTA_CB_PAGES_HELD : URDOS_OTA_CB_PAGES_TS)
#define URDOS_OTA_CB_LIST_MAX (URDOS_OTA_CB_LIST_HEAD + URDOS_OTA_CB_PAGES_MAX * URDOS_OTA_CB_USER)

/*
 * X(first, last, name, use): TS 102 225 v19 Table 5 whole, 16 rows, with '0B' and '0C' of TS 31.115 v19 clause 7. A code
 * is one the card sends, or why it never does: over SMS-PP a sender that cannot be authenticated gets no response
 * (TS 31.115 v19 clause 4.2), which takes '06' with it, the code of a header the card cannot interpret, whose response
 * has no security (Table 5); the other rows name what this card has no use for.
 */
typedef enum {
    URDOS_OTA_STATUS_SENT = 1,
    /* The failure leaves the sender unauthenticated: the packet is discarded without a response. */
    URDOS_OTA_STATUS_UNAUTHENTICATED,
    /*
     * Nothing in this card leads to it: one SM always fits, the card answers within its command, and over USSD
     * the receiver's room keeps the Response Packet within one USSD String, so no SEND USSD is owed ('0C').
     */
    URDOS_OTA_STATUS_NO_CAUSE,
    /* Reserved, or for proprietary use. */
    URDOS_OTA_STATUS_NOT_DEFINED
} urdos_ota_status_use;

#define URDOS_OTA_STATUS_TABLE(X)                                                                          \
    X(0x00u, 0x00u, POR_OK, URDOS_OTA_STATUS_SENT)                                                         \
    X(0x01u, 0x01u, RC_CC_DS_FAILED, URDOS_OTA_STATUS_UNAUTHENTICATED)                                     \
    X(0x02u, 0x02u, CNTR_LOW, URDOS_OTA_STATUS_SENT)                                                       \
    X(0x03u, 0x03u, CNTR_HIGH, URDOS_OTA_STATUS_SENT)                                                      \
    X(0x04u, 0x04u, CNTR_BLOCKED, URDOS_OTA_STATUS_SENT)                                                   \
    X(0x05u, 0x05u, CIPHERING_ERROR, URDOS_OTA_STATUS_UNAUTHENTICATED)                                     \
    X(0x06u, 0x06u, UNIDENTIFIED_SECURITY_ERROR, URDOS_OTA_STATUS_UNAUTHENTICATED)                         \
    X(0x07u, 0x07u, INSUFFICIENT_MEMORY, URDOS_OTA_STATUS_SENT)                                            \
    X(0x08u, 0x08u, MORE_TIME, URDOS_OTA_STATUS_NO_CAUSE)                                                  \
    X(0x09u, 0x09u, TAR_UNKNOWN, URDOS_OTA_STATUS_UNAUTHENTICATED)                                         \
    X(0x0Au, 0x0Au, INSUFFICIENT_SECURITY_LEVEL, URDOS_OTA_STATUS_SENT)                                    \
    X(0x0Bu, 0x0Bu, RESPONSE_BY_SMS_SUBMIT, URDOS_OTA_STATUS_SENT)                                         \
    X(0x0Cu, 0x0Cu, RESPONSE_BY_USSD, URDOS_OTA_STATUS_NO_CAUSE)                                           \
    X(0x0Du, 0xBFu, RESERVED, URDOS_OTA_STATUS_NOT_DEFINED)                                                \
    X(0xC0u, 0xFEu, PROPRIETARY, URDOS_OTA_STATUS_NOT_DEFINED)                                             \
    X(0xFFu, 0xFFu, RESERVED_FF, URDOS_OTA_STATUS_NOT_DEFINED)

#define URDOS_OTA_STATUS_NAME(first, last, name, use) URDOS_OTA_##name = (first),
enum { URDOS_OTA_STATUS_TABLE(URDOS_OTA_STATUS_NAME) };
#undef URDOS_OTA_STATUS_NAME

/*
 * X(value, name, use): the MSL Parameter of TS 102 226 v19 clause 8.2.1.3.2.4.1 whole, 5 rows. Only Minimum SPI1 is
 * read; a receiver configured with another one fails every check (it names nothing this card can compare).
 */
#define URDOS_OTA_MSL_PARAMETER_TABLE(X)                                                                   \
    X(0x00u, 0x00u, RFU_00, false)                                                                         \
    X(0x01u, 0x01u, MINIMUM_SPI1, true)                                                                    \
    X(0x02u, 0x7Fu, RFU, false)                                                                            \
    X(0x80u, 0xFEu, PROPRIETARY, false)                                                                    \
    X(0xFFu, 0xFFu, RFU_FF, false)

/*
 * A key set of one key version (Annex A.1: key 01 for KIc, 02 for KID): AES, or a triple DES key
 * of 16 or 24 octets (TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1, page 14 and 15; register
 * page UX-38). A provider that leaves kic_tdea and kid_tdea false hands AES keys; "The algorithm
 * to be used with the key shall be the algorithm associated with the key" (Annex A.2).
 */
typedef struct {
    uint8_t kic_len; /* AES 16, 24 or 32; triple DES 16 (two keys) or 24 (three) */
    uint8_t kic[URDOS_OTA_KEY_MAX];
    uint8_t kid_len; /* as kic_len */
    uint8_t kid[URDOS_OTA_KEY_MAX];
    /*
     * The one length of cryptographic checksum its CMAC key accepts and makes (TS 102
     * 225 v19 clause 5.1.3.1): 4 or 8. A triple DES KID makes the full last block, 8.
     */
    uint8_t cc_len;
    bool kic_tdea;
    bool kid_tdea;
} urdos_ota_keys;

/*
 * A receiving application, by its TAR (TS 101 220 v19): one of the build's list, or an RFM instance of the profile
 * (urdos/rfm.h). Each callback gets the receiver it was found as, its context.
 */
typedef struct urdos_ota_receiver {
    uint8_t tar[3];
    /* Its minimum security level (TS 102 226 v19 clause 8.2.1.3.2.4): no field (0), or an MSL Parameter and its data. */
    uint8_t msl_len;
    uint8_t msl[2];
    /* The key set of key version 1 to 15; false for a version it has none of. */
    bool (*keys)(const struct urdos_ota_receiver *self, struct urdos_card *card, uint8_t version, urdos_ota_keys *out);
    /*
     * The counter of a key version (Annex A.1), and its new value. set_counter is called inside the command that
     * brought the packet, so that the value and what the packet did are committed together; false when it could not
     * be written, and the packet is then not processed.
     */
    bool (*counter)(const struct urdos_ota_receiver *self, struct urdos_card *card, uint8_t version, uint8_t value[URDOS_OTA_COUNTER]);
    bool (*set_counter)(const struct urdos_ota_receiver *self, struct urdos_card *card, uint8_t version,
                        const uint8_t value[URDOS_OTA_COUNTER]);
    /* The application message, and its additional response data: at most `cap` octets, cap <= URDOS_OTA_ANSWER_MAX. */
    void (*process)(const struct urdos_ota_receiver *self, struct urdos_card *card, const uint8_t *message, uint16_t len,
                    uint8_t *answer, uint16_t cap, uint16_t *answer_len);
} urdos_ota_receiver;

/* The receiving applications of the build, a list that ends with NULL (none in the default image); the store's after them. */
extern const urdos_ota_receiver *const *urdos_ota_receivers;

/*
 * A receiver of a range of TARs with its own key addressing: the USAT Interpreter of TS 31.114 v8.0.0.
 * A list of its own, looked at after the build's receivers of one TAR and before the profile's, so
 * that the members of urdos_ota_receiver stay as every receiver before it initialises them.
 */
typedef struct urdos_ota_range_receiver {
    /* Its keys, counter and processing as for any receiver; `base.tar` is not read. */
    urdos_ota_receiver base;
    /*
     * Whether it takes a packet of this TAR (TS 31.114 clause 5.3.1, Table 5.1: one receiver for three ranges). The TAR
     * of the packet is in card->ota.packet_tar for every callback of that packet.
     */
    bool (*claims)(const struct urdos_ota_range_receiver *self, struct urdos_card *card, const uint8_t tar[3]);
    /*
     * Key indexes instead of key versions (TS 31.114 clauses 5.2, 5.3.1.1.4 and 5.3.1.1.5): the high nibbles of KIc and
     * KID name a key of 0 to 15 each, independently ("Each KIc value shall be uniquely addressable by a 4 bit value
     * within the configuration"), so neither TS 102 225 v19 Annex A.2's rule that the two versions agree nor Table A.1's
     * reserved version 0 applies; `base.keys` is asked for the KIc's index and for the KID's. One counter per
     * configuration (Table 5.2), whatever the indexes: `base.counter` and `base.set_counter` are asked for version 0.
     */
    bool key_indexes;
    /*
     * Run once the header is read and before any key is taken: false discards the packet with no response, no counter
     * written and no processing ("the secured message can not be processed and shall be discarded", TS 31.114 clauses
     * 5.3.1.1.7 and 5.3.1.2). NULL admits every packet.
     */
    bool (*admit)(const struct urdos_ota_range_receiver *self, struct urdos_card *card, uint8_t spi1, uint8_t kic, uint8_t kid);
    /*
     * With the slot free and nothing of a packet owed (urdos_ota_issue_owed): a message of
     * its own to send, made with urdos_ota_send_packet (the USAT Interpreter's UIO messages,
     * TS 31.114 v8.0.0 clause 5.4). True when it made one. NULL: it sends nothing.
     */
    bool (*send)(const struct urdos_ota_range_receiver *self, struct urdos_card *card);
    /*
     * A Response Packet for a TAR it claims came in a single SMS-PP (IEI '71', TS 31.115
     * v19 clause 4.4): the user data whole, its header '02 71 00' first (the reverse
     * Proof of Receipt of TS 31.114 v8.0.0 clause 5.2). NULL: such a packet is ignored.
     */
    void (*por)(const struct urdos_ota_range_receiver *self, struct urdos_card *card, const uint8_t *ud, uint16_t len);
} urdos_ota_range_receiver;

/*
 * A Command Packet the card sends (TS 102 225 v19 clause 5.1, Table 1; TS 31.115 v19 clauses 4.2 and 4.3): its header, its
 * keys, the application message, and the SMS-SUBMIT that carries it. TP-DA in the address form of TS 23.040 v19 clause
 * 9.1.2.5 (its length octet the useful semi-octets), `address` the Service Centre's TON/NPI and digits (TS 102 223 v18.3
 * clause 8.1) for SEND SHORT MESSAGE; the first octet of the TPDU as configured (TS 31.114 v8.0.0 clause 6.1.2.11.4).
 */
typedef struct {
    uint8_t spi1;
    uint8_t spi2;
    uint8_t kic;
    uint8_t kid;
    uint8_t tar[3];
    uint8_t counter[URDOS_OTA_COUNTER];
    urdos_ota_keys keys;
    uint8_t da_len;
    uint8_t da[12];
    uint8_t address_len;
    uint8_t address[12];
    uint8_t pid;
    uint8_t dcs;
    uint8_t vp;
    uint8_t first;
} urdos_ota_outgoing;

/*
 * The Command Packet of `o` around `data` made and owed as SMS-SUBMITs (one SM, or concatenated with the CPI in the first,
 * TS 31.115 v19 clause 4.3), sent when the slot is free as a Proof of Receipt is; while it waits an SMS-PP download is
 * answered '93 00'. False, nothing owed: a Proof of Receipt or an action waits, the terminal offers no SEND SHORT MESSAGE,
 * the security asked for is none the card makes (AES and CRC only, a counter of '10' or '11' with ciphering or a CC, as
 * for what it receives), or the packet would not fit URDOS_OTA_POR_SEGMENTS_MAX SMs.
 */
bool urdos_ota_send_packet(struct urdos_card *card, const urdos_ota_outgoing *o, const uint8_t *data, uint16_t len);

/*
 * What the SMS-PP of the packet being processed carried, as the SCWS's failure report takes it
 * (urdos/scp81.h urdos_scp81_origin: TP-OA, TP-PID, TP-DCS, the Service Centre address, the TAR; OMA SCWS
 * V1.2.1 clause 14.3.2.9.7). Not known (all zero) for a packet that did not come by SMS-PP or had no TP-OA.
 */
struct urdos_scp81_origin;
void urdos_ota_scws_origin(const struct urdos_card *card, struct urdos_scp81_origin *out);

/*
 * The Response Packet `ud` (the user data of one SM, '02 71 00' first, TS 31.115 v19 clause 4.4) checked against the Command
 * Packet `o` the card sent (TS 102 225 v19 clause 5.2, Tables 3 and 4): RPL and RHL, the security its SPI2 asked for (the
 * PoR's RC or CC, PoR ciphered with the KIc), the TAR and the counter copied from the command. Its status code and the
 * additional response data (without padding) out; false for a packet that does not pass, nothing out then.
 */
bool urdos_ota_check_response(struct urdos_card *card, const urdos_ota_outgoing *o, const uint8_t *ud, uint16_t len, uint8_t *status,
                              uint16_t *data_len);

/* The range receivers of the build, a list that ends with NULL (none in the default image). */
extern const urdos_ota_range_receiver *const *urdos_ota_range_receivers;

/* A proactive command a remote management script asked for: what urdos_proactive_issue takes. */
typedef struct {
    uint8_t type;
    uint8_t qualifier;
    uint8_t destination;
    uint8_t len;
    uint8_t objects[URDOS_OTA_ACTION_MAX];
} urdos_ota_action;

/*
 * The octets of the secured packets, in RAM of the card session and out of card.c's copy of
 * urdos_ota around each command: the segments of a concatenated message at the place of
 * their sequence number with their lengths, a whole Command Packet from CPL on, its secured
 * data deciphered, and what a checksum is computed over. Wiped on every exit of the packet.
 */
/*
 * data_rcv at most what one response holds inside an SCP03 session at level '33' (256 less the R-MAC and the
 * padding of R-ENCRYPTION: 239, Amendment D v1.1.2 clauses 6.2.5 and 6.2.7); the STORE DATA of a TP-DA and a
 * CoAP message, at most what a Command Packet of URDOS_OTA_RESPONSE_MAX octets carries (core/src/lwm2m.c).
 */
#define URDOS_OTA_LWM2M_RCV_MAX 239u
#define URDOS_OTA_LWM2M_STORE_MAX 512u

/*
 * The USAT Interpreter's RAM, given by the port (urdos_ui_attach) to a build with the option usat_interpreter
 * only; urdos_ota_octets.ui points to it, NULL in a build without it, where the interpreter refuses to start
 * (urdos_ui_refused). The layout of urdos_ota_octets, and so of urdos_card, is one with the option or without.
 */
typedef struct urdos_ui_octets {
    /*
     * The USAT Interpreter (core/src/usat_store.c, usat_admin.c): an item of its store read whole,
     * its keys' item, and the UIO message that waits (urdos_ui_session.outbox_len octets of it).
     */
    uint8_t ui_item[URDOS_UI_ITEM_MAX];
    uint8_t ui_keys[URDOS_UI_KEYS_MOST];
    uint8_t ui_outbox[URDOS_UI_OUTBOX_MAX];
    /*
     * The interpreter's machine (urdos/usat_machine.h): the page it renders, the temporary variable area, the OTP
     * its kept variables wait under, the history list's entries. Valid as far as urdos_ui_session's lengths say.
     */
    uint8_t ui_page[URDOS_UI_PAGE_MAX];
    uint8_t ui_temp[URDOS_UI_TEMP_MOST];
    uint8_t ui_otp[URDOS_UI_OTP_MAX];
    urdos_ui_history_octets ui_history;
    uint8_t ui_incoming[URDOS_UI_INCOMING_MAX];
    uint8_t ui_gateway[URDOS_UI_GATEWAY_MAX];
    uint8_t ui_target[URDOS_UI_HISTORY_REF];
    uint8_t ui_submit[URDOS_UI_HISTORY_SUBMIT];
    /* The running plug-in's arguments and the PIN entries it holds (urdos_ui_session.plug_*), wiped at its end. */
    uint8_t ui_plugin_args[URDOS_UI_PLUGIN_ARGS_MAX];
    uint8_t ui_plugin_entry[URDOS_UI_PIN_MAX];
    uint8_t ui_plugin_new[URDOS_UI_PIN_MAX];
    /* Row A223, A227: the menu entries the interpreter published (urdos/usat_machine.h URDOS_UI_MENU_SLOT). */
    uint8_t ui_menu[URDOS_UI_MENU_MAX][URDOS_UI_MENU_SLOT];
} urdos_ui_octets;

typedef struct {
    uint8_t segments[URDOS_OTA_SEGMENTS_MAX][URDOS_OTA_SLOT_PLACE];
    uint8_t lengths[URDOS_OTA_SEGMENTS_MAX];
    uint8_t packet[URDOS_OTA_PACKET_MAX];
    uint8_t secured[URDOS_OTA_PACKET_MAX];
    /* The checksum's input: also the list a formatted message's applet is triggered with (applet_process). */
    uint8_t input[URDOS_OTA_APPLET_LIST_MAX];
    /* Row A237: the pages of an unformatted Cell Broadcast message, and its list built in place (URDOS_OTA_CB_LIST_MAX). */
    uint8_t cb_list[URDOS_OTA_CB_LIST_MAX];
    /*
     * The receiving application's answer, and the Response Packet
     * from its '02 71 00' on, kept while its SMS-SUBMITs wait.
     */
    uint8_t answer[URDOS_OTA_ANSWER_MAX];
    uint8_t response[URDOS_OTA_RESPONSE_MAX];
    /*
     * core/src/lwm2m.c: the CoAP request the LwM2M UICC Application holds for GET DATA (data_rcv), and the blocks of
     * STORE DATA until the last; their lengths in urdos_ota, so that a command that does not hold takes them back.
     */
    uint8_t lwm2m_rcv[URDOS_OTA_LWM2M_RCV_MAX];
    uint8_t lwm2m_store[URDOS_OTA_LWM2M_STORE_MAX];
    /* The USAT Interpreter's octets (urdos_ui_octets above), or NULL: the port gave none. */
    urdos_ui_octets *ui;
} urdos_ota_octets;

/* The room of a chain's file context and PIN status (core/src/rfm.c holds them to the types they copy). */
#define URDOS_OTA_CHAIN_SELECTION_MAX 32u
#define URDOS_OTA_CHAIN_PINS_MAX 8u

/* What the secured packets leave for after their command, in RAM for the card session (core/src/ota.c). */
typedef struct {
    /*
     * A Proof of Receipt by SMS-SUBMIT that waits for the slot (TS 31.115 v19 clauses 4.4 and 4.5), its octets in
     * urdos_card.ota_octets.response: their number, the SMs it takes and the next to go, the reference of a
     * concatenated one, the TP-DA, TP-PID and TP-DCS of its SMS-SUBMITs, and the address of the Service Centre the
     * command came through (choices 221, 224, 225). While one waits, an SMS-PP download is answered '93 00'.
     */
    bool submit_owed;
    uint16_t submit_len;
    uint8_t submit_segments;
    uint8_t submit_next;
    uint8_t submit_ref;
    uint8_t submit_da_len;
    uint8_t submit_da[12];
    uint8_t submit_pid;
    uint8_t submit_dcs;
    /*
     * A Command Packet the card sends rather than a Proof of Receipt (urdos_ota_send_packet): the IEI '70' in its first SM,
     * its first octet, and its TP-VP when the first octet's TP-VPF says relative.
     */
    bool submit_command;
    uint8_t submit_first;
    bool submit_has_vp;
    uint8_t submit_vp;
    /*
     * The actions of the packet's script that wait for the slot, in urdos_card.owed[0..owed_count), the
     * next at owed_head, and the place of the SMS-SUBMIT among them. Kept here, so that the copy card.c
     * makes of this structure around each command is the mark that a failed commit goes back to.
     */
    uint8_t owed_count;
    uint8_t owed_head;
    uint8_t submit_at;
    /*
     * The concatenated message being reassembled (choices 218 to 220), its octets in urdos_card.ota_octets: its
     * reference and the form of its element, its maximum number (0: no message), the segments received (bit n - 1 for
     * sequence n), the generation of the slot (card.c drops a slot a failed command started, urdos_ota_restore), whether
     * octets of it are still to be wiped, its TP-OA, and the TP-PID, TP-DCS and Address of its first segment.
     */
    uint16_t cat_ref;
    /* Row A237: 16 bits, for the pages of an unformatted Cell Broadcast message (up to URDOS_OTA_CB_PAGES_TS). */
    uint16_t cat_mask;
    bool cat_wide;
    uint8_t cat_max;
    uint8_t cat_generation;
    bool cat_dirty;
    uint8_t cat_origin_len;
    uint8_t cat_origin[12];
    uint8_t cat_pid;
    uint8_t cat_dcs;
    uint8_t cat_address_len;
    uint8_t cat_address[12];
    /*
     * The bearer of the message in the slot (an SMS-PP download, a short message stored in EF SMS, Cell Broadcast pages,
     * USSD Messages: core/src/ota.c BEARER_*), a message of another bearer dropping it as one of another reference does;
     * and whether its first segment held a Command Packet (false: an unformatted message linked for the applets of TS
     * 31.130 v19.2.0 clause 6.2, whose segments are kept only while an applet is registered to its event).
     */
    uint8_t cat_bearer;
    bool cat_command;
    /*
     * The status word a toolkit applet triggered by a formatted message gave (TS 31.130 v19.2.0 clause 6.1.1: an exception with
     * reason code '6F XX' of EVENT_FORMATTED_SMS_PP_ENV; TS 102 241 v18.1 clause 6.1.1: REPLY_BUSY '93 00'), 0 for none.
     */
    uint16_t applet_sw;
    uint8_t address_len;
    uint8_t address[12];
    /* The status of the last packet's response, sent or not; 0xFF when the last envelope brought no packet to answer. */
    uint8_t last_status;
    /*
     * That packet's TAR and whether its secured data came ciphered (SPI1 b3, TS 102 225 v19 clause 5.1.1), for a port
     * that shows what a command did (the Pico 2's display); nothing of the keys or the content. Valid while last_status
     * is not 0xFF.
     */
    uint8_t last_tar[3];
    bool last_ciphered;
    /*
     * The security of the packet a receiver is processing (TS 102 225 v19 clause 5.1.1, Table 3): its first SPI octet,
     * KIc and KID. A security domain's commands read it: their DEK is key '03' of the packet's key version.
     */
    uint8_t packet_spi1;
    uint8_t packet_kic;
    uint8_t packet_kid;
    /* The TAR of the packet being taken, from the moment its receiver is looked for (urdos_ota_range_receiver.claims). */
    uint8_t packet_tar[3];
    /*
     * What else the SMS-PP of the packet a receiver is processing carried, beside packet_origin (its TP-OA):
     * TP-PID, TP-DCS and the envelope's Service Centre address, and whether it came by SMS-PP at all (false
     * over SMS-CB, USSD and the generic form, which have no TP-OA). The SCWS's failure report goes to that
     * sender with those parameters (OMA SCWS V1.2.1 clause 14.3.2.9.7; core/src/ota.c urdos_ota_scws_origin).
     */
    bool packet_sms;
    uint8_t packet_pid;
    uint8_t packet_dcs;
    uint8_t packet_address_len;
    uint8_t packet_address[12];
    /*
     * Script Chaining (TS 102 226 v19 clauses 5.2.1.4, 7.0): the chain under way, the receiver it
     * belongs to (the TAR of a secured packet, or the AID of an HTTPS command session) and whether
     * it is a RAM chain; for RFM the file context and the PIN verification status the last script of
     * it left, restored by the next one (opaque here: a urdos_selection of urdos/card.h, which comes
     * after this header). RAM of the card session: "delete chaining information upon card reset".
     */
    bool chain_open;
    bool chain_ram;
    uint8_t chain_key_len;
    uint8_t chain_key[16];
    uint8_t chain_selection[URDOS_OTA_CHAIN_SELECTION_MAX];
    uint8_t chain_pins[URDOS_OTA_CHAIN_PINS_MAX];
    /*
     * For core/src/lwm2m.c: the TP-OA of the packet a receiver is processing, and the lengths of
     * the LwM2M UICC Application's request held for GET DATA and of its STORE DATA blocks
     * (urdos_ota_octets), the next block number, and whether octets of them are still to be wiped.
     * (The LwM2M message is a Command Packet sent by urdos_ota_send_packet, submit_command above.)
     */
    uint8_t packet_origin_len;
    uint8_t packet_origin[12];
    uint16_t lwm2m_held;
    uint16_t lwm2m_staged;
    uint8_t lwm2m_block;
    bool lwm2m_dirty;
    /* The USAT Interpreter's RAM of the card session (urdos/usat_interp.h): kept or taken back with each command. */
    urdos_ui_session ui;
    /*
     * A233: a PUSH of a secured packet whose answer waits for the terminal (TS 102 226 v19 clauses 9.1.1 to 9.1.3).
     * The session sets push_ours when one of its PUSHes waits, and push_format (1 compact, 2 expanded) when the
     * script's last command was that PUSH; the answer is then the OTA side's to take (urdos_bip_push_result), and when
     * a Proof of Receipt is due (push_por) it goes by SMS-SUBMIT with that answer in place of the PUSH's status (TS
     * 31.116 v19 clause 7.1): what the response needs of the packet, keys excepted (read again as it goes), and the
     * additional response data the session gave. RAM of the card session, cleared on reset with the rest of urdos_ota.
     */
    uint8_t push_format;
    bool push_ours;
    bool push_por;
    bool push_compact;
    uint8_t push_spi1;
    uint8_t push_spi2;
    uint8_t push_kic;
    uint8_t push_kid;
    uint8_t push_tar[3];
    uint8_t push_counter[URDOS_OTA_COUNTER];
    uint8_t push_origin_len;
    uint8_t push_origin[12];
    uint8_t push_address_len;
    uint8_t push_address[12];
    uint8_t push_pid;
    uint8_t push_dcs;
    uint8_t push_answer_len;
    uint8_t push_answer[URDOS_OTA_PUSH_ANSWER_MAX];
} urdos_ota;

/*
 * TS 31.111 v19.4 clause 7.6.2: the UICC response of an ENVELOPE (USSD DATA DOWNLOAD) is at most 182 octets; the USSD
 * String of a Response Packet (TS 31.115 v19 clause 6.3, Annex A) fits it.
 */
#define URDOS_OTA_USSD_RESPONSE_MAX 182u

/* The owed action of an index taken out of card->owed, the later ones moved up (TS 31.111 v19.4 clause 6.4.7, core/src/rfm.c). */
void urdos_ota_drop_owed(struct urdos_card *card, uint8_t index);

#endif
