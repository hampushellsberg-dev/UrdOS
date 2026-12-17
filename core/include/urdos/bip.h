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
 * UrdOS: the Bearer Independent Protocol whole (TS 102 223 v18.3 clauses 6.4.27 to 6.4.34, 6.6.27 to 6.6.34, 7.5.10,
 * 7.5.11, 7.5.14, 8.52 to 8.59, 8.63, 8.68, 8.70; TS 31.111 v19.4 clauses 6.4.27, 6.6.27, 8.52, 8.83, 8.110): every
 * bearer of OPEN CHANNEL, UICC Server Mode and Terminal Server Mode, the options of each command, the answers and
 * events the card reads; and the BIP agent, the toolkit application that runs PUSH (TS 102 226 v19 clause 9, TS 31.116
 * v19 clause 7) and CAT_TP (TS 102 127 V15.0.0, urdos/cattp.h) over a channel.
 *
 * Each table is one list here, transcribed a second time in tests/test_bip_channels.c, which compares the two row by row.
 */
#ifndef URDOS_BIP_H
#define URDOS_BIP_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/cattp.h"
#include "urdos/sw.h"

struct urdos_card;

/* The kinds of OPEN CHANNEL: the clauses of TS 102 223 v18.3 6.4.27.1 to 6.4.27.6 and TS 31.111 v19.4 6.4.27.5, 6.4.27.8. */
typedef enum {
    URDOS_BIP_CS = 1,
    URDOS_BIP_PACKET,
    URDOS_BIP_LOCAL,
    URDOS_BIP_DEFAULT,
    URDOS_BIP_UICC_SERVER,
    URDOS_BIP_TERMINAL_SERVER,
    URDOS_BIP_WLAN,
    URDOS_BIP_IMS
} urdos_bip_kind;

/* Whether the card opens a bearer type: built, or not issued with the reason in the row. */
typedef enum {
    URDOS_BIP_ISSUED = 1,
    /* cdma2000: CDMA is left out. */
    URDOS_BIP_EXCLUDED,
    /* Reserved by the documents: no coding to issue. */
    URDOS_BIP_RESERVED
} urdos_bip_use;

/*
 * X(value, name, kind, use, byte, bit, parameters_min, parameters_max): TS 102 223 v18.3 clause 8.52 whole
 * with the 3GPP values of TS 31.111 v19.4 clause 8.52.0 (15 values, '0F' and '11' to 'FF' reserved): the kind
 * of OPEN CHANNEL that carries it, the bit of the TERMINAL PROFILE that offers it (clause 5.2; byte 0: none of
 * its own, see the row), and the length of its bearer parameters (TS 31.111 v19.4 clauses 8.52.1 to 8.52.6; TS
 * 102 223 v18.3 clause 8.52 for the default bearer, X = 0, and for the local links, a Service Identifier and a
 * Service Record of clause 8.63, two octets at least). '0C' NG-RAN has no profile bit: it is offered with the
 * packet data service of byte 13 bit 2, whose bearer '02' names NG-RAN too (TS 31.111 v19.4 clause 8.52.0).
 * '04', a local link independent of the technology, is offered by any local bearer bit (byte 0 bit 0).
 */
#define URDOS_BIP_BEARER_TABLE(X)                                                                          \
    X(0x01u, CSD, URDOS_BIP_CS, URDOS_BIP_ISSUED, 13u, 1u, 3u, 3u)                                         \
    X(0x02u, GPRS_UTRAN_EUTRAN_NGRAN, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 13u, 2u, 6u, 6u)                 \
    X(0x03u, DEFAULT_BEARER, URDOS_BIP_DEFAULT, URDOS_BIP_ISSUED, 12u, 1u, 0u, 0u)                         \
    X(0x04u, LOCAL_LINK_TECHNOLOGY_INDEPENDENT, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 0u, 0u, 2u, 240u)        \
    X(0x05u, BLUETOOTH, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 3u, 2u, 240u)                              \
    X(0x06u, IRDA, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 4u, 2u, 240u)                                   \
    X(0x07u, RS232, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 5u, 2u, 240u)                                  \
    X(0x08u, CDMA2000_PACKET_DATA_SERVICE, URDOS_BIP_PACKET, URDOS_BIP_EXCLUDED, 0u, 0u, 0u, 0u)           \
    X(0x09u, UTRAN_PACKET_SERVICE_WITH_EXTENDED_PARAMETERS, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 22u, 1u, 17u, 17u) \
    X(0x0Au, I_WLAN, URDOS_BIP_WLAN, URDOS_BIP_ISSUED, 30u, 1u, 0u, 0u)                                    \
    X(0x0Bu, EUTRAN_MAPPED_UTRAN, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 17u, 7u, 2u, 14u)                    \
    X(0x0Cu, NG_RAN, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 13u, 2u, 1u, 16u)                                 \
    X(0x0Du, RESERVED_FOR_3GPP_0D, URDOS_BIP_PACKET, URDOS_BIP_RESERVED, 0u, 0u, 0u, 0u)                  \
    X(0x0Eu, RESERVED_FOR_3GPP_0E, URDOS_BIP_PACKET, URDOS_BIP_RESERVED, 0u, 0u, 0u, 0u)                  \
    X(0x10u, USB, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 18u, 3u, 2u, 240u)
/* The WLAN bearer of TS 31.111 v19.4 byte 33 bit 7 offers '0A' as well as I-WLAN's byte 30 bit 1. */
#define URDOS_BIP_WLAN_BYTE 33u
#define URDOS_BIP_WLAN_BIT 7u

/*
 * X(value, name, byte, bit, kind): clause 8.59 whole, the transport protocol types (6 rows; others reserved), each with
 * its bit of byte 17 (clause 5.2) and the kind of channel it is used in.
 */
#define URDOS_BIP_TRANSPORT_TABLE(X)                                                                        \
    X(0x01u, UDP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, 17u, 2u, 0u)                                       \
    X(0x02u, TCP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, 17u, 1u, 0u)                                       \
    X(0x03u, TCP_UICC_IN_SERVER_MODE, 17u, 3u, URDOS_BIP_UICC_SERVER)                                      \
    X(0x04u, UDP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION, 17u, 5u, URDOS_BIP_TERMINAL_SERVER)                 \
    X(0x05u, TCP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION, 17u, 4u, URDOS_BIP_TERMINAL_SERVER)                 \
    X(0x06u, DIRECT_COMMUNICATION_CHANNEL, 17u, 6u, URDOS_BIP_TERMINAL_SERVER)
#define URDOS_BIP_TRANSPORT_UDP_REMOTE 0x01u
#define URDOS_BIP_TRANSPORT_TCP_REMOTE 0x02u
#define URDOS_BIP_TRANSPORT_TCP_SERVER 0x03u
#define URDOS_BIP_TRANSPORT_DIRECT 0x06u

/*
 * Clause 8.56 byte 3 per kind of channel. UICC Server Mode, bits 7 and 8: X(value, name), 00 CLOSED, 01 LISTEN,
 * 10 ESTABLISHED, 11 reserved; Terminal Server Mode with TCP or a direct channel: 00 closed, 10 established, 01 and 11
 * reserved; Terminal Server Mode with UDP: bits 4 to 8 RFU; the other bearers: bit 8 the link (packet data service).
 */
#define URDOS_BIP_TCP_STATE_TABLE(X) \
    X(0x00u, TCP_CLOSED)              \
    X(0x01u, TCP_LISTEN)              \
    X(0x02u, TCP_ESTABLISHED)         \
    X(0x03u, TCP_RESERVED)
#define URDOS_BIP_TCP_STATE_NAME(value, name) URDOS_BIP_##name = (value),
enum { URDOS_BIP_TCP_STATE_TABLE(URDOS_BIP_TCP_STATE_NAME) };
#undef URDOS_BIP_TCP_STATE_NAME

/*
 * X(byte, bit, name): the bits of the TERMINAL PROFILE (TS 102 223 v18.3 clause 5.2, TS 31.111 v19.4 clause 5.2) the BIP
 * side reads, 35 rows, held to their rows by tests/test_bip_channels.c.
 */
#define URDOS_BIP_PROFILE_BITS(X)                                                   \
    X(6u, 3u, EVENT_DATA_AVAILABLE)                                                \
    X(6u, 4u, EVENT_CHANNEL_STATUS)                                                \
    X(6u, 7u, EVENT_LOCAL_CONNECTION)                                              \
    X(12u, 1u, OPEN_CHANNEL)                                                       \
    X(12u, 2u, CLOSE_CHANNEL)                                                      \
    X(12u, 3u, RECEIVE_DATA)                                                       \
    X(12u, 4u, SEND_DATA)                                                          \
    X(12u, 5u, GET_CHANNEL_STATUS)                                                 \
    X(12u, 6u, SERVICE_SEARCH)                                                     \
    X(12u, 7u, GET_SERVICE_INFORMATION)                                            \
    X(12u, 8u, DECLARE_SERVICE)                                                    \
    X(13u, 1u, CSD)                                                                \
    X(13u, 2u, GPRS)                                                               \
    X(13u, 3u, BLUETOOTH)                                                          \
    X(13u, 4u, IRDA)                                                               \
    X(13u, 5u, RS232)                                                              \
    X(17u, 1u, TCP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION)                          \
    X(17u, 2u, UDP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION)                          \
    X(17u, 3u, TCP_UICC_IN_SERVER_MODE)                                            \
    X(17u, 4u, TCP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION)                           \
    X(17u, 5u, UDP_UICC_IN_CLIENT_MODE_LOCAL_CONNECTION)                           \
    X(17u, 6u, DIRECT_COMMUNICATION_CHANNEL)                                       \
    X(17u, 7u, E_UTRAN)                                                            \
    X(17u, 8u, HSDPA)                                                              \
    X(18u, 3u, USB)                                                                \
    X(22u, 1u, UTRAN_PS_WITH_EXTENDED_PARAMETERS)                                  \
    X(30u, 1u, I_WLAN_BEARER)                                                      \
    X(31u, 3u, CONFIRMATION_PARAMETERS_FOR_OPEN_CHANNEL_IN_TERMINAL_SERVER_MODE)   \
    X(32u, 1u, IMS_AS_A_BEARER_FOR_BIP)                                            \
    X(32u, 4u, LAUNCH_PARAMETERS_FOR_OPEN_CHANNEL_IN_TERMINAL_SERVER_MODE)         \
    X(32u, 5u, DIRECT_COMMUNICATION_CHANNEL_FOR_OPEN_CHANNEL_IN_TERMINAL_SERVER_MODE) \
    X(33u, 1u, DNS_SERVER_ADDRESS_REQUEST)                                         \
    X(33u, 2u, NETWORK_ACCESS_NAME_REUSE_INDICATION)                               \
    X(33u, 7u, WLAN_BEARER)                                                        \
    X(36u, 3u, NON_IP_DATA_DELIVERY)

/* Clause 8.6, the qualifier bits of the BIP commands. OPEN CHANNEL for CS, packet data, local and default bearer: */
#define URDOS_BIP_OPEN_IMMEDIATE 0x01u
#define URDOS_BIP_OPEN_RECONNECT 0x02u
#define URDOS_BIP_OPEN_BACKGROUND 0x04u
#define URDOS_BIP_OPEN_DNS 0x08u
/* OPEN CHANNEL for Terminal Server Mode, bit 1: "launch parameters following". */
#define URDOS_BIP_OPEN_LAUNCH_PARAMETERS 0x01u
/* CLOSE CHANNEL: packet data service, bit 1 the Network Access Name reuse; UICC Server Mode, bit 1 back to LISTEN. */
#define URDOS_BIP_CLOSE_NAN_REUSE 0x01u
#define URDOS_BIP_CLOSE_TO_LISTEN 0x01u
/* SEND DATA bit 1: "send data immediately", else "store data in Tx buffer". */
#define URDOS_BIP_SEND_IMMEDIATELY 0x01u
/* DECLARE SERVICE bit 1: delete the service, else add it. */
#define URDOS_BIP_DECLARE_DELETE 0x01u

/* X(value, name): clause 8.63 whole, the Local Bearer Technology identifiers ('05' to 'FF' RFU). */
#define URDOS_BIP_LOCAL_TECHNOLOGY_TABLE(X) \
    X(0x00u, TECHNOLOGY_INDEPENDENT)        \
    X(0x01u, BLUETOOTH)                     \
    X(0x02u, IRDA)                          \
    X(0x03u, RS232)                         \
    X(0x04u, USB)
/* X(value, name): clause 8.68 whole, the coding types of a Remote Entity Address ('02' to 'FF' reserved). */
#define URDOS_BIP_REMOTE_CODING_TABLE(X) \
    X(0x00u, IEEE_802_16_2009_48_BIT)     \
    X(0x01u, IRDA_32_BIT)

/* Tags of TS 101 220 v19 Table 7.23 the BIP commands carry besides those of urdos/cat.h. */
#define URDOS_BIP_TAG_DURATION 0x04u
#define URDOS_BIP_TAG_ALPHA 0x05u
#define URDOS_BIP_TAG_ADDRESS 0x06u
#define URDOS_BIP_TAG_SUBADDRESS 0x08u
#define URDOS_BIP_TAG_TEXT_STRING 0x0Du
#define URDOS_BIP_TAG_ICON 0x1Eu
#define URDOS_BIP_TAG_SERVICE_RECORD 0x41u
#define URDOS_BIP_TAG_NETWORK_ACCESS_NAME 0x47u
#define URDOS_BIP_TAG_REMOTE_ENTITY_ADDRESS 0x49u
#define URDOS_BIP_TAG_I_WLAN_IDENTIFIER 0x4Au
#define URDOS_BIP_TAG_TEXT_ATTRIBUTE 0x50u
#define URDOS_BIP_TAG_FRAME_IDENTIFIER 0x68u
#define URDOS_BIP_TAG_IARI 0x76u
/* The types of command of clause 9.4 the BIP side issues besides those of urdos/cat.h. */
#define URDOS_BIP_SERVICE_SEARCH 0x45u
#define URDOS_BIP_GET_SERVICE_INFORMATION 0x46u
#define URDOS_BIP_DECLARE_SERVICE 0x47u
/* Tags of TS 101 220 v19 Table 7.23 of the local bearers' services (TS 102 223 v18.3 clauses 8.64 to 8.67). */
#define URDOS_BIP_TAG_DEVICE_FILTER 0x42u
#define URDOS_BIP_TAG_SERVICE_SEARCH 0x43u
#define URDOS_BIP_TAG_ATTRIBUTE_INFORMATION 0x44u
#define URDOS_BIP_TAG_SERVICE_AVAILABILITY 0x45u
/*
 * Clause 8.67: one service of a Service Availability, by technology: Bluetooth BD_ADDR 6, ServiceRecordHandle 4, CoD 3,
 * Device_Name 20; IrDA address 4, Character Set 1, ServiceHints 2, Device_NickName 20; at most 7. The other
 * technologies are RFU there.
 */
#define URDOS_BIP_SERVICE_BLUETOOTH 33u
#define URDOS_BIP_SERVICE_IRDA 27u
#define URDOS_BIP_SERVICES_MAX 7u
/* The Local Connection event (clause 8.25). */
#define URDOS_BIP_EVENT_LOCAL_CONNECTION 0x0Du

/* An octet string the request points at; len 0 with present true is the null data object (clause 8.2: length '00'). */
typedef struct {
    bool present;
    uint8_t len;
    const uint8_t *value;
} urdos_bip_bytes;

/*
 * An OPEN CHANNEL, every object of its tables (TS 102 223 v18.3 clauses 6.6.27.1 to 6.6.27.6; TS 31.111 v19.4 6.6.27.1,
 * 6.6.27.2): a value with present false is left out. urdos_bip_open_channel writes the objects in the order of the
 * kind's table and refuses what the table does not have for the kind, a mandatory object missing, a conditional one
 * without its condition, or a facility the profile does not offer.
 */
typedef struct {
    uint8_t kind; /* urdos_bip_kind */
    uint8_t qualifier;
    urdos_bip_bytes alpha;          /* 8.2 */
    urdos_bip_bytes icon;           /* 8.31: qualifier and identifier */
    urdos_bip_bytes address;        /* 8.1, CS: TON/NPI and the number */
    urdos_bip_bytes subaddress;     /* 8.3 */
    urdos_bip_bytes duration1;      /* 8.8: time unit and interval */
    urdos_bip_bytes duration2;
    uint8_t bearer_type;            /* 8.52, not for UICC or Terminal Server Mode or IMS */
    urdos_bip_bytes bearer_parameters;
    uint16_t buffer;                /* 8.55 */
    urdos_bip_bytes network_access_name; /* 8.70 */
    urdos_bip_bytes local_address;  /* 8.58: type and address; present with len 0 asks for a dynamic one */
    urdos_bip_bytes login;          /* 8.15: DCS and text */
    urdos_bip_bytes password;
    bool has_transport;             /* 8.59 */
    uint8_t transport;
    uint16_t port;
    urdos_bip_bytes destination;    /* 8.58: type and address */
    urdos_bip_bytes remote_entity;  /* 8.68: coding type and address */
    urdos_bip_bytes wlan_identifier; /* TS 31.111 v19.4 8.83 */
    urdos_bip_bytes iari;           /* TS 31.111 v19.4 8.110 */
    urdos_bip_bytes text_attribute; /* 8.72 */
    urdos_bip_bytes frame;          /* 8.80 */
} urdos_bip_open;

/* The channels of clause 8.7, '21' to '27'. */
#define URDOS_BIP_CHANNELS 7u

/* What the card knows of a channel the terminal assigned (TS 102 223 v18.3 clauses 6.8.18 to 6.8.21, 7.5.10, 7.5.11). */
typedef struct {
    bool open;
    uint8_t owner;
    uint8_t kind;          /* urdos_bip_kind */
    uint8_t transport;     /* 0 without a transport level */
    uint8_t status;        /* clause 8.56 byte 3 */
    uint8_t further;       /* clause 8.56 byte 4 */
    uint16_t buffer;       /* the buffer size the terminal gave */
    uint8_t bearer_type;
    uint8_t available;     /* Data available's Channel data length; 'FF' more than 255 */
} urdos_bip_channel;

/* What the terminal answered to an OPEN CHANNEL (clauses 6.8.18 to 6.8.21, 8.104). */
typedef struct {
    bool has_status;
    uint8_t channel;       /* 1 to 7; 0 "no channel available" */
    uint8_t status;
    uint8_t further;
    bool has_bearer;
    uint8_t bearer_type;
    bool has_buffer;
    uint16_t buffer;
    bool has_local_address;
    uint8_t local_address_len;
    uint8_t local_address[17];
    uint8_t dns_count;     /* DNS server address objects */
} urdos_bip_opened;

/* An ENVELOPE (EVENT DOWNLOAD - Local Connection), clause 7.5.14.2. */
typedef struct {
    uint8_t technology;     /* the Service Record's Local Bearer Technology identifier */
    uint8_t service;        /* its Service Identifier */
    uint8_t record_len;
    const uint8_t *record;
    bool has_remote;
    uint8_t remote_len;
    const uint8_t *remote;  /* coding type and address */
    bool has_transport;
    uint8_t transport;
    uint16_t port;
    bool has_remote_transport_address;
    uint8_t remote_transport_address_len;
    const uint8_t *remote_transport_address;
} urdos_bip_local_connection;

/* The BIP agent's work (core/src/cattp_link.c). */
typedef enum {
    URDOS_BIP_AGENT_IDLE = 0,
    /* A PUSH asks for an OPEN CHANNEL, issued at the agent's next turn. */
    URDOS_BIP_AGENT_OPEN_OWED,
    URDOS_BIP_AGENT_OPEN_ISSUED,
    /* The channel is there; a CAT_TP link, a TCP connection's identification packet, or nothing more is asked. */
    URDOS_BIP_AGENT_CHANNEL,
    URDOS_BIP_AGENT_CLOSE_OWED,
    URDOS_BIP_AGENT_CLOSE_ISSUED
} urdos_bip_agent_state;

/* What a PUSH asked (TS 102 226 v19 clause 9.2.0, P2), and its answer once the agent knows it. */
#define URDOS_BIP_PUSH_OPEN 0x01u
#define URDOS_BIP_PUSH_CATTP 0x02u
#define URDOS_BIP_PUSH_TCP 0x03u
#define URDOS_BIP_PUSH_IDENTIFICATION 0x04u
/* TS 102 226 v19 clause 9.2.2: the additional response data of a CAT_TP link that did not reach OPEN. */
#define URDOS_BIP_PUSH_SYN_SENT_FAILED 0x01u
#define URDOS_BIP_PUSH_SYN_ACK_NOT_RECEIVED 0x02u
#define URDOS_BIP_PUSH_ACK_SENT_FAILED 0x03u
/* The most of a PUSH result's additional data: the Result TLV of the TERMINAL RESPONSE (TS 102 226 v19 clause 9.2.1). */
#define URDOS_BIP_PUSH_ANSWER_MAX 12u
/* The objects of an OPEN CHANNEL a PUSH builds, at most what the proactive slot holds after its two objects. */
#define URDOS_BIP_OBJECTS_MAX 240u
/* The most one SEND DATA or RECEIVE DATA carries here: what one proactive command or response of 255 octets leaves. */
#define URDOS_BIP_CHUNK 0xE0u

typedef struct {
    bool pending;        /* a PUSH waits for its answer */
    bool answered;       /* the answer below is final and not yet taken */
    uint8_t p2;
    uint8_t next_p2;     /* a PUSH '02' or '04' that waits for the channel of a '01' or '03' in the same script */
    urdos_sw sw;
    uint8_t answer_len;
    uint8_t answer[URDOS_BIP_PUSH_ANSWER_MAX];
} urdos_bip_push_state;

/*
 * The agent's buffers: a CAT_TP PDU and its four octets more (URDOS_CATTP_PDU_MAX + 4), or a whole secured packet of a TCP
 * connection, the longest Command Packet urdos_ota_tcp takes (URDOS_OTA_PACKET_MAX of secured data behind CPI, a CPL and
 * a CHL of three octets each at most) or Response Packet it leaves (URDOS_OTA_RESPONSE_MAX, 537): core/src/cattp_link.c
 * holds the figure to both.
 */
/* 680: five segments, URDOS_OTA_PACKET_MAX 670 and its 7, 677. */
#define URDOS_BIP_STREAM_MAX 680u

/*
 * The identification data of a PUSH (TS 102 226 v19 clauses 9.2.2 and 9.2.4: "shall be used as identification data in
 * the SYN PDU", "in the identification packet"), kept whole: a Channel data object's length is one octet.
 */
#define URDOS_BIP_IDENT_MAX 255u

/*
 * The maximum of retries of the agent's CAT_TP links (TS 102 127 V15.0.0 clause 5.3.2.4: "The maximum value
 * of retries shall be configurable and it shall require at least one retry"): a setting of the BIP agent,
 * the build's meson option cattp_retries, default 3 (site-docs/register/ux-52-cattp-retries-setting.md). A
 * PDU is sent again this many times before Figure 36 resets the connection with reason '05'.
 */
#ifndef URDOS_BIP_CATTP_RETRIES
#define URDOS_BIP_CATTP_RETRIES 3u
#endif
_Static_assert(URDOS_BIP_CATTP_RETRIES >= 1u && URDOS_BIP_CATTP_RETRIES <= 255u,
               "TS 102 127 V15.0.0 clause 5.3.2.4: at least one retry; the engine counts them in an octet");

typedef struct {
    urdos_bip_channel channels[URDOS_BIP_CHANNELS];
    /* The agent. */
    uint8_t state;       /* urdos_bip_agent_state */
    uint8_t channel;     /* its channel, 1 to 7 */
    uint8_t qualifier;   /* of the OPEN CHANNEL it owes */
    uint16_t objects_len;
    uint8_t objects[URDOS_BIP_OBJECTS_MAX];
    urdos_bip_push_state push;
    /* CAT_TP over the channel: the remote port, the SYN's identification, the SDU size the PUSH asked for. */
    bool cattp_wanted;
    uint16_t cattp_port;
    uint16_t cattp_sdu;
    uint8_t ident_len;
    uint8_t ident[URDOS_BIP_IDENT_MAX];
    /* The identification packet of a TCP connection (TS 102 225 v19 Table 6) that waits to go out. */
    bool ident_owed;
    urdos_cattp_conn cattp;
    /*
     * A packet SDU going out in SEND DATA commands, and one coming in by RECEIVE DATA (TS 102 127 V15.0.0 clause
     * 6.1); on a PUSH's TCP connection the stream of secured packets (TS 102 225 v19 clause 7), a Command Packet
     * in, its Response Packet out (URDOS_BIP_STREAM_MAX, room for the longest of either, urdos/ota.h).
     */
    uint16_t tx_len;
    uint16_t tx_at;
    uint8_t tx[URDOS_BIP_STREAM_MAX];
    uint16_t rx_len;
    uint8_t rx[URDOS_BIP_STREAM_MAX];
    bool rx_owed;
    /* A Local Connection waiting for its OPEN CHANNEL (clause 7.5.14.1): the bearer from the event. */
    bool local_owed;
    uint8_t local_bearer;
    uint8_t local_service;
    uint8_t local_remote_len;
    uint8_t local_remote[8];
    /* What the PDU in tx is to the PUSH's report (TS 102 226 v19 clause 9.2.2): the SYN, the first ACK, or other. */
    uint8_t tx_kind;
    /* Turns of the agent with nothing to send since the last tick (core/src/cattp_link.c, TURNS_PER_TICK). */
    uint8_t idle_turns;
    /* Secured packets handed to the OTA side over CAT_TP or TCP, and the last one's length (for the tests). */
    uint16_t ota_packets;
    uint16_t ota_last_len;
} urdos_bip;

/* The agent's owner id among the toolkit applications, and the application itself (core/src/cattp_link.c). */
#define URDOS_BIP_AGENT_ID 0xB2u
struct urdos_toolkit_application;
extern const struct urdos_toolkit_application urdos_bip_agent_application;

/* ---- core/src/bip.c ---- */

/* Every BIP channel and the agent cleared: a reset or a new card session. */
void urdos_bip_clear(struct urdos_card *card);
/* OPEN CHANNEL of any kind (urdos_bip_open's rules); false when it is refused or the slot is taken. */
bool urdos_bip_open_channel(struct urdos_card *card, uint8_t owner, const urdos_bip_open *request);
/* The objects of such an OPEN CHANNEL into out, without issuing it: false and *len 0 when refused. */
bool urdos_bip_open_objects(const struct urdos_card *card, const urdos_bip_open *request, uint8_t *out, uint16_t cap, uint16_t *len);
/*
 * CLOSE CHANNEL with its qualifier (clause 8.6: the NAN reuse for a packet data channel, back to LISTEN for UICC Server
 * Mode) and an optional Alpha identifier; the qualifier is refused for a channel of another kind, and the NAN reuse
 * when byte 33 bit 2 is not offered.
 */
bool urdos_bip_close_channel(struct urdos_card *card, uint8_t owner, uint8_t channel, uint8_t qualifier, const urdos_bip_bytes *alpha);
/* SEND DATA, stored in the Tx buffer or sent immediately (clause 6.4.30), with an optional Alpha identifier. */
bool urdos_bip_send_data(struct urdos_card *card, uint8_t owner, uint8_t channel, bool immediately, const uint8_t *data,
                         uint16_t len, const urdos_bip_bytes *alpha);
/* DECLARE SERVICE (clauses 6.4.34, 6.6.34): add or delete a service of the local bearers, with its transport level or none. */
bool urdos_bip_declare_service(struct urdos_card *card, uint8_t owner, bool remove, uint8_t technology, uint8_t service,
                               const uint8_t *record, uint8_t record_len, const uint8_t *transport_level);
/*
 * SERVICE SEARCH (clauses 6.4.32, 6.6.32): the Service Search of a technology (clause 8.65), a Device Filter (clause
 * 8.64; Bluetooth pairs of Class_Of_Device and its mask, IrDA service hints; RFU for the other technologies) or none, an
 * optional Alpha identifier. GET SERVICE INFORMATION (clauses 6.4.33, 6.6.33): the Attribute Information (clause 8.66).
 */
bool urdos_bip_service_search(struct urdos_card *card, uint8_t owner, uint8_t technology, const uint8_t *search, uint8_t search_len,
                              const uint8_t *filter, uint8_t filter_len, const urdos_bip_bytes *alpha);
bool urdos_bip_get_service_information(struct urdos_card *card, uint8_t owner, uint8_t technology, const uint8_t *attributes,
                                       uint8_t attributes_len, const urdos_bip_bytes *alpha);
/* The Service Availability of a TERMINAL RESPONSE to SERVICE SEARCH (clause 8.67): the services, each `*each` long. */
bool urdos_bip_read_service_availability(const uint8_t *response, uint16_t len, uint8_t technology, uint8_t *count,
                                         uint8_t *each, const uint8_t **services);
/* The Service Record of a TERMINAL RESPONSE to GET SERVICE INFORMATION (clause 6.8.24, coded as clause 8.63). */
bool urdos_bip_read_service_record(const uint8_t *response, uint16_t len, uint8_t *technology, uint8_t *service,
                                   const uint8_t **record, uint8_t *record_len);
/* The objects of a TERMINAL RESPONSE to OPEN CHANNEL. */
bool urdos_bip_read_opened(const uint8_t *response, uint16_t len, urdos_bip_opened *opened);
/*
 * A Channel status of clause 8.56 as its kind reads it: the identifier, and the link (true when established, for the
 * bearers with bit 8) or the TCP state (UICC and Terminal Server Mode, the rows of URDOS_BIP_TCP_STATE_TABLE).
 */
bool urdos_bip_status_established(uint8_t kind, uint8_t transport, uint8_t status);
uint8_t urdos_bip_status_tcp_state(uint8_t status);
/* ENVELOPE (EVENT DOWNLOAD) objects after the Event list: Data available, Channel status, Local Connection. */
bool urdos_bip_read_data_available(const uint8_t *objects, uint16_t len, uint8_t *channel, uint8_t *available);
bool urdos_bip_read_channel_status(const uint8_t *objects, uint16_t len, uint8_t *channel, uint8_t *status, uint8_t *further);
/*
 * Data available and Channel status are the OS's own session events; the runtime notes them in the channel
 * table (available; status and further of an open channel) before it hands them to the channel's owner.
 */
void urdos_bip_note_event(struct urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len);
bool urdos_bip_read_local_connection(const uint8_t *objects, uint16_t len, urdos_bip_local_connection *event);
/* The bearer type's row: its kind and whether the profile offers it; false for a value of no row or not issued. */
bool urdos_bip_bearer_offered(const struct urdos_card *card, uint8_t bearer_type, uint8_t *kind);
/* The channel record of a channel identifier, NULL outside 1 to 7. */
urdos_bip_channel *urdos_bip_channel_of(struct urdos_card *card, uint8_t channel);

/* ---- core/src/cattp_link.c ---- */

/*
 * The PUSH command (TS 102 226 v19 clause 9.2) as the receiving application of a secured packet or of the Multiplexing
 * Application at TAR 'B2 02 00' runs it: the status word now ('6A 80', '6A 86', or URDOS_SW_OK when the agent took the
 * request), the final answer later by urdos_bip_push_result. `defaults` are the application's own OPEN CHANNEL objects,
 * under those of the command (clause 9.2.1); NULL for the agent's.
 */
urdos_sw urdos_bip_push(struct urdos_card *card, uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t len);
/* The final answer of the last PUSH, taken once: its status word and additional response data. */
bool urdos_bip_push_result(struct urdos_card *card, urdos_sw *sw, uint8_t *answer, uint8_t cap, uint8_t *answer_len);
/*
 * EF NCP-IP (TS 31.102 v19.5 clause 4.2.90): the first record, in record order, whose Data Destination Address Range holds
 * the address (type '21' or '57' and its octets); its Access Point Name, Login, Password and Bearer description values.
 */
typedef struct {
    uint8_t apn_len;
    const uint8_t *apn;
    bool has_login;
    uint8_t login_len;
    const uint8_t *login;
    bool has_password;
    uint8_t password_len;
    const uint8_t *password;
    bool has_bearer;
    uint8_t bearer_len;
    const uint8_t *bearer;
} urdos_bip_ncp;
bool urdos_bip_ncp_record(const uint8_t *record, uint16_t len, uint8_t type, const uint8_t *address, uint8_t address_len,
                          urdos_bip_ncp *out);
/*
 * A secured packet that came over CAT_TP or over a PUSH's TCP connection (TS 102 225 v19 clauses
 * 6 and 7): the Command Packet whole, CPI '01' first; the Response Packet (RPI '02') back into
 * response. Provided by core/src/ota.c (urdos_ota_tcp); true when the packet was taken whole.
 */
bool urdos_ota_ip_packet(struct urdos_card *card, const uint8_t *packet, uint16_t len, uint8_t *response, uint16_t cap,
                         uint16_t *response_len);
/* Whether octets are one whole Command Packet of TS 102 225 v19 clause 6: CPI '01' and a BER length that covers the rest. */
bool urdos_bip_command_packet(const uint8_t *octets, uint16_t len);
/* The identification packet of TS 102 225 v19 Table 6: '03', its BER length, a Channel data object of the data. */
uint16_t urdos_bip_identification_packet(const uint8_t *data, uint8_t len, uint8_t *out, uint16_t cap);

#endif
