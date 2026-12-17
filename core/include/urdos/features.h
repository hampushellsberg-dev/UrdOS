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

/* UrdOS: the feature table. Everything the card declares about itself is generated from it. */
#ifndef URDOS_FEATURES_H
#define URDOS_FEATURES_H

#include <stdbool.h>
#include <stdint.h>

/*
 * 1 when the build declares what the card has beyond the recorded download's card (tests/data/download/load.log):
 * EUICCInfo2's further claims (core/src/isdr.c). The meson option euiccinfo2_more_claims sets it; on by default
 * and in the builds that do not set it; 0 answers as the recorded download's card. The installation's warnings it
 * held as well keep their hold apart (URDOS_INSTALL_SERVICE_WARNINGS below).
 */
#ifndef URDOS_EUICCINFO2_MORE_CLAIMS
#define URDOS_EUICCINFO2_MORE_CLAIMS 1
#endif

/* Clock stop indicator of the first TA after T=15 (ISO/IEC 7816-3; example in TS 102 221 v18.4 Annex D). */
typedef enum {
    URDOS_CLOCK_STOP_NOT_SUPPORTED = 0,
    URDOS_CLOCK_STOP_LOW = 1,
    URDOS_CLOCK_STOP_HIGH = 2,
    URDOS_CLOCK_STOP_NO_PREFERENCE = 3
} urdos_clock_stop;

/*
 * The card functions that a profile's service tables (EF.UST, EF.IST) and a profile header's
 * services list both depend on, one switch each: 1 when this build has the function. The interpreter
 * refuses a header whose eUICC-Mandatory-services names a function whose switch is 0, and both ways
 * of installing a profile clear the services that wait for one (urdos_services_settle,
 * tools/data/uicc_services.tsv). A gate that builds a function sets its switch.
 */
/*
 * The toolkit services the card does not do: call and SMS control, RUN AT COMMAND, USSD download, the
 * terminal applications, the IMS and URI services; UST 72, Additional TERMINAL PROFILE after UICC activation
 * (a TERMINAL PROFILE is taken at any time, and begins a new CAT session of the card: its applications start
 * over). The proactive session itself, the event download and the BIP channels are the card's in every build
 * (core/src/toolkit.c); what it does of the services is split out: SMS-PP download, SMS-CB download and the
 * connectivity parameters below. tools/data/uicc_services.tsv gives each service its function and reason.
 */
#define URDOS_HAS_TOOLKIT 0
#define URDOS_HAS_SMS_PP_DOWNLOAD 1 /* data download via SMS-PP: the secured packet, built */
/* Data download via SMS-CB, UST 29: ENVELOPE (CELL BROADCAST DOWNLOAD), TS 31.111 v19.4 clause
 * 7.1.2.2, the Command Packet of TS 31.115 v19 clause 5 (core/src/ota.c urdos_ota_cell_broadcast). */
#define URDOS_HAS_SMS_CB_DOWNLOAD 1
/* Connectivity Parameters for USIM IP connections, UST 80: EF NCP-IP, read by the BIP agent for a PUSH's
 * TCP connection (TS 31.116 v19 clause 7.2; core/src/cattp_link.c), which is in every default build. */
#define URDOS_HAS_NCP_IP 1
#define URDOS_HAS_USAT_PAIRING 0 /* USAT application pairing (TS 33.187) */
#define URDOS_HAS_BER_TLV 1      /* BER-TLV structured EFs, with RETRIEVE DATA and SET DATA */
#define URDOS_HAS_AKA_GBA 1      /* the GBA contexts of AUTHENTICATE: GBA_U of TS 33.220 v19.1 */
#define URDOS_HAS_AKA_LKE 1      /* the local key establishment contexts of AUTHENTICATE, odd instruction (TS 33.110 v19) */
#define URDOS_HAS_AKA_MBMS 1     /* the MBMS contexts of AUTHENTICATE (TS 33.246 v19.0.0 with MIKEY, urdos/mbms.h) */
#define URDOS_HAS_AKA_VGCS 0     /* the VGCS/VBS context of AUTHENTICATE */
#define URDOS_HAS_AKA_HTTP 0     /* the HTTP Digest context of the ISIM's AUTHENTICATE */
#define URDOS_HAS_BCAST 0        /* OMA BCAST and its command */
#define URDOS_HAS_EAKA 1         /* the enhanced SQN calculation of EF eAKA: AUTS with f5** of TS 35.249 */
#define URDOS_HAS_NAI 1          /* GET IDENTITY for a SUPI of type NSI, GLI or GCI */
#define URDOS_HAS_SUCI_NSWO 1    /* the SUCI 5G NSWO context of GET IDENTITY */
#define URDOS_HAS_NETWORK_ID 1   /* a private network's identifier in a SUCI NAI */
/*
 * The UICC's ProSe and 5G ProSe usage information reporting (TS 31.111 v19.4 clauses 7.12 and 7.13:
 * ENVELOPE (ProSe Report) and (5G ProSe Report), kept until the BIP upload of TS 24.334 clause 10.3.1 and
 * TS 24.554 clause 7.6.1 is acknowledged): service 9 of EF PST and service 8 of EF 5G_PROSE_ST (TS 31.102
 * v19.5 clauses 4.4.8.11, 4.4.13.2). The toolkit's; the two TS 24 documents are not in the library.
 */
#define URDOS_HAS_PROSE_UIR 0
/*
 * The hybrid SUCI scheme 0xC, X25519 and ML-KEM-768 (urdos/suci_hybrid.h), outside the card's standards.
 * 1 when the build has its code (the meson option suci_hybrid: on for the workstation's builds, off for
 * the cross builds unless asked); even then it is taken only on a card whose port gave it its memory
 * (urdos_card.suci_hybrid, none by default): off by default. No service of a service table names it.
 */
#ifndef URDOS_HAS_SUCI_HYBRID
#define URDOS_HAS_SUCI_HYBRID 0
#endif
/*
 * Three toolkit applications are build options, off in the release: the SCWS local server (urdos/scws.h), the USAT
 * Interpreter (urdos/usat_machine.h) and the eCAT client (urdos/ecat.h). The core's code is the same in every build;
 * a port lists an application and gives it its RAM only in a build with its option (the meson options scws_local,
 * usat_interpreter and ecat for the workstation's urdos-host, urdos-mkimage and tests, on by default; the Pico 2's
 * CMake URDOS_SCWS_LOCAL, URDOS_USAT_INTERPRETER and URDOS_ECAT, on only with URDOS_EVERY_OPTION). Without its RAM
 * an application refuses to start. No service of a service table names them (tools/data/uicc_services.tsv).
 */
#ifndef URDOS_HAS_SCWS_LOCAL
#define URDOS_HAS_SCWS_LOCAL 1
#endif
#ifndef URDOS_HAS_USAT_INTERPRETER
#define URDOS_HAS_USAT_INTERPRETER 1
#endif
#ifndef URDOS_HAS_ECAT
#define URDOS_HAS_ECAT 1
#endif

#define URDOS_FUNCTION_TOOLKIT 0x0001u
#define URDOS_FUNCTION_USAT_PAIRING 0x0002u
#define URDOS_FUNCTION_BER_TLV 0x0004u
#define URDOS_FUNCTION_AKA_GBA 0x0008u
#define URDOS_FUNCTION_AKA_LKE 0x0010u
#define URDOS_FUNCTION_AKA_MBMS 0x0020u
#define URDOS_FUNCTION_AKA_VGCS 0x0040u
#define URDOS_FUNCTION_AKA_HTTP 0x0080u
#define URDOS_FUNCTION_BCAST 0x0100u
#define URDOS_FUNCTION_NAI 0x0200u
#define URDOS_FUNCTION_SUCI_NSWO 0x0400u
#define URDOS_FUNCTION_NETWORK_ID 0x0800u
#define URDOS_FUNCTION_SMS_PP_DOWNLOAD 0x1000u
#define URDOS_FUNCTION_PROSE_UIR 0x2000u
#define URDOS_FUNCTION_SMS_CB_DOWNLOAD 0x4000u
#define URDOS_FUNCTION_NCP_IP 0x8000u
#define URDOS_FUNCTIONS_ALL 0xFFFFu

#define URDOS_FUNCTIONS_BUILT                                                                                                \
    ((URDOS_HAS_TOOLKIT ? URDOS_FUNCTION_TOOLKIT : 0u) | (URDOS_HAS_USAT_PAIRING ? URDOS_FUNCTION_USAT_PAIRING : 0u) |     \
     (URDOS_HAS_BER_TLV ? URDOS_FUNCTION_BER_TLV : 0u) | (URDOS_HAS_AKA_GBA ? URDOS_FUNCTION_AKA_GBA : 0u) |               \
     (URDOS_HAS_AKA_LKE ? URDOS_FUNCTION_AKA_LKE : 0u) | (URDOS_HAS_AKA_MBMS ? URDOS_FUNCTION_AKA_MBMS : 0u) |             \
     (URDOS_HAS_AKA_VGCS ? URDOS_FUNCTION_AKA_VGCS : 0u) | (URDOS_HAS_AKA_HTTP ? URDOS_FUNCTION_AKA_HTTP : 0u) |           \
     (URDOS_HAS_BCAST ? URDOS_FUNCTION_BCAST : 0u) | (URDOS_HAS_NAI ? URDOS_FUNCTION_NAI : 0u) |                           \
     (URDOS_HAS_SUCI_NSWO ? URDOS_FUNCTION_SUCI_NSWO : 0u) | (URDOS_HAS_NETWORK_ID ? URDOS_FUNCTION_NETWORK_ID : 0u) |   \
     (URDOS_HAS_SMS_PP_DOWNLOAD ? URDOS_FUNCTION_SMS_PP_DOWNLOAD : 0u) | (URDOS_HAS_PROSE_UIR ? URDOS_FUNCTION_PROSE_UIR : 0u) | \
     (URDOS_HAS_SMS_CB_DOWNLOAD ? URDOS_FUNCTION_SMS_CB_DOWNLOAD : 0u) | (URDOS_HAS_NCP_IP ? URDOS_FUNCTION_NCP_IP : 0u))

#define URDOS_VOLTAGE_CLASS_A 0x01u
#define URDOS_VOLTAGE_CLASS_B 0x02u
#define URDOS_VOLTAGE_CLASS_C 0x04u

typedef struct {
    /* TA1: the highest (F, D) offered. TS 102 221 v18.4 clause 6.3.2. */
    uint8_t ta1;
    uint8_t clock_stop;      /* urdos_clock_stop */
    uint8_t voltage_classes; /* URDOS_VOLTAGE_CLASS_* */
    /* Selection methods the command layer implements (clause 11.1.1.2, Table 11.1). */
    bool select_by_file_id;
    bool select_by_path;
    bool select_by_aid;
    /* A right truncated DF name selects too (clause 8.5.1.2); a multi-application card has to offer it. */
    bool select_by_partial_aid;
    /* SELECT can return the FCP template (Table 11.2). */
    bool select_returns_fcp;
    bool ef_dir;
    bool sfi;
    bool record_number;
    /* Logical channels including the basic one (clause 10.3). */
    uint8_t logical_channels;
    /* eUICC-related functions, first TB after T=15 (clause 6.3.3, Table 6.7). */
    bool euicc_functions;
    /*
     * The same TB's b4, "Secure Channel supported as defined in ETSI TS 102 484": the
     * procedures of TS 102 484 v11.2 (clause 5.1.1); with b3, "Secured APDU - Platform to
     * Platform required", which a card says by its keys (card.c). Not yet in the build's ATR.
     */
    bool secure_channel;
    bool secure_channel_required;
    /* TERMINAL CAPABILITY is implemented; the FCP of the MF asks the terminal for it (clause 11.1.1.4.6.8). */
    bool terminal_capability;
    /* The suspension procedure, SUSPEND UICC (clause 11.1.22). EF UMPC of an image has to say the same (clause 13.6). */
    bool uicc_suspension;
    /*
     * EF UMPC (clause 13.6, Table 13.8): the most the card draws from the terminal's supply in a
     * session, '0A' to '3C' mA, and whether it needs an increased idle current when the clock is
     * stopped.
     */
    uint8_t max_power_ma;
    bool increased_idle_current;
    /* URDOS_FUNCTION_*: the functions above this build has; URDOS_FUNCTIONS_BUILT, a test may set others. */
    uint16_t functions;
} urdos_features;

/* The UICC characteristics byte of the MF (Table 11.6), from the same facts as the ATR's clock stop and class bits. */
uint8_t urdos_features_uicc_characteristics(const urdos_features *features);

/* The features of this build. */
extern const urdos_features urdos_build_features;

/* EF UMPC under the MF (clause 13.6). */
#define URDOS_FID_UMPC 0x2F08u
#define URDOS_UMPC_SIZE 5u
/* The content of EF UMPC for a card of these features: its own bytes 1 and 3, the operator's time-out T_OP as given, RFU zero. */
void urdos_features_umpc(const urdos_features *features, uint8_t t_op, uint8_t out[URDOS_UMPC_SIZE]);
struct urdos_fs;
/*
 * Write into an EF UMPC that a profile made what the card says of itself, keeping the one byte
 * that is the profile's, T_OP ('FF' when the profile gave none). "During the creation of EF UMPC,
 * the eUICC may ignore any modification provided by the Profile ... except for the content of
 * the second byte" (TCA eUICC Profile Package v3.4.1 clause 8.3.5, and Annex A for the MF
 * template). Does nothing where there is no transparent EF UMPC; false when the storage fails.
 */
bool urdos_umpc_settle(struct urdos_fs *fs, const urdos_features *features);
/*
 * Whether the EF UMPC of a file system already carries the current these features declare in its byte 1
 * (clause 13.6, Table 13.8): true where there is no transparent EF UMPC to settle or its first octet is
 * features->max_power_ma; false when it says another figure or cannot be read. The image tool and an
 * installation write the build's description (urdos_build_features); a board that declares another current
 * (ports/pico2/board.h PICO2_SUPPLY_MA) settles the file of the file system it starts on with this as its
 * test (core/src/card.c start_platform), so that the file is written once and never at a start after.
 */
bool urdos_umpc_declares(struct urdos_fs *fs, const urdos_features *features);

/*
 * Clear in the service table of every USIM (EF.UST) and ISIM (EF.IST) the services
 * that wait for a function the features lack, as the profile package format asks
 * of the eUICC (the services and their functions: tools/data/uicc_services.tsv).
 * An application is known by the application code of its name, whichever element
 * made it; a table that is not a transparent EF is left as it is, and one shorter
 * than the list is never grown. False when the storage fails.
 */
bool urdos_services_settle(struct urdos_fs *fs, const urdos_features *features);

/*
 * 1 when the installation gives the feature-not-supported warning of each service
 * table it clears (core/src/pkg_install.c services_settle; TCA v3.4.1 clause 8.3.5).
 * These warnings are held apart from euiccinfo2_more_claims: 0 unless the build sets
 * it, as the card of the recorded download cleared the bits without a word.
 */
#ifndef URDOS_INSTALL_SERVICE_WARNINGS
#define URDOS_INSTALL_SERVICE_WARNINGS 0
#endif

/*
 * euiccFirmwareVersion of EUICCInfo2 (core/src/isdr.c): this release's. Only the build of the test that replays a recorded
 * download sets another, the recorded card's (tests/test_download_replay.py).
 */
#ifndef URDOS_FIRMWARE_VERSION
#define URDOS_FIRMWARE_VERSION 1u, 0u, 0u
#endif

#endif
