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
 * UrdOS: Remote File Management (TS 102 226 v19 clauses 4 to 7), the receiving application of the
 * RFM instances a profile installs (urdos/sd.h). A secured packet's message (urdos/ota.h) is a
 * command script that runs as a command session of its own: its own selection, starting at the MF
 * or at the instance's ADF, its own channel, and the instance's access domain in place of the
 * terminal's PINs; what the terminal has selected and verified is as it was when the session ends.
 */
#ifndef URDOS_RFM_H
#define URDOS_RFM_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/ins.h"
#include "urdos/sd.h"

/*
 * X(first, last, name, add_byte, add_bit): the key references of TS 102 221 v18.4 Table 9.3 whole (31 rows; ALW and NEV
 * are its other two), and the bit of the Access Domain Data of the UICC access mechanism that grants each (TS 102 226
 * v19 clause 8.2.1.3.2.5.2): byte 1 to 3 and bit 1 to 8, or 0 and 0 for a key reference no bit grants. ALWays is byte 3
 * bit 3 there; NEVer is granted by none.
 */
#define URDOS_RFM_KEY_REFERENCE_TABLE(X)                       \
    X(0x01u, 0x01u, PIN_APPL_1, 1u, 1u)                        \
    X(0x02u, 0x02u, PIN_APPL_2, 1u, 2u)                        \
    X(0x03u, 0x03u, PIN_APPL_3, 1u, 3u)                        \
    X(0x04u, 0x04u, PIN_APPL_4, 1u, 4u)                        \
    X(0x05u, 0x05u, PIN_APPL_5, 1u, 5u)                        \
    X(0x06u, 0x06u, PIN_APPL_6, 1u, 6u)                        \
    X(0x07u, 0x07u, PIN_APPL_7, 1u, 7u)                        \
    X(0x08u, 0x08u, PIN_APPL_8, 1u, 8u)                        \
    X(0x09u, 0x09u, RFU_09, 0u, 0u)                            \
    X(0x0Au, 0x0Au, ADM1, 2u, 1u)                              \
    X(0x0Bu, 0x0Bu, ADM2, 2u, 2u)                              \
    X(0x0Cu, 0x0Cu, ADM3, 2u, 3u)                              \
    X(0x0Du, 0x0Du, ADM4, 2u, 4u)                              \
    X(0x0Eu, 0x0Eu, ADM5, 2u, 5u)                              \
    X(0x11u, 0x11u, UNIVERSAL_PIN, 0u, 0u)                     \
    X(0x12u, 0x1Eu, RFU_GLOBAL, 0u, 0u)                        \
    X(0x81u, 0x81u, SECOND_PIN_APPL_1, 3u, 4u)                 \
    X(0x82u, 0x82u, SECOND_PIN_APPL_2, 3u, 4u)                 \
    X(0x83u, 0x83u, SECOND_PIN_APPL_3, 3u, 4u)                 \
    X(0x84u, 0x84u, SECOND_PIN_APPL_4, 3u, 4u)                 \
    X(0x85u, 0x85u, SECOND_PIN_APPL_5, 3u, 4u)                 \
    X(0x86u, 0x86u, SECOND_PIN_APPL_6, 3u, 4u)                 \
    X(0x87u, 0x87u, SECOND_PIN_APPL_7, 3u, 4u)                 \
    X(0x88u, 0x88u, SECOND_PIN_APPL_8, 3u, 4u)                 \
    X(0x89u, 0x89u, RFU_89, 0u, 0u)                            \
    X(0x8Au, 0x8Au, ADM6, 2u, 6u)                              \
    X(0x8Bu, 0x8Bu, ADM7, 2u, 7u)                              \
    X(0x8Cu, 0x8Cu, ADM8, 2u, 8u)                              \
    X(0x8Du, 0x8Du, ADM9, 3u, 1u)                              \
    X(0x8Eu, 0x8Eu, ADM10, 3u, 2u)                             \
    X(0x90u, 0x9Eu, RFU_LOCAL, 0u, 0u)
#define URDOS_RFM_ADD_ALWAYS_BYTE 3u

/* A domain receiver whose domain and ascendants have no SCP80 key set (GP UICC Configuration v2.0 3.1.2.1.3). */
#define URDOS_RFM_NO_KEY_DOMAIN 0xFFu
#define URDOS_RFM_ADD_ALWAYS_BIT 3u
/* Byte 3 bit 4, the Local PIN: "only applicable for ADF". */
#define URDOS_RFM_ADD_LOCAL_BYTE 3u
#define URDOS_RFM_ADD_LOCAL_BIT 4u

/* The data format of a TAR (TS 101 220 v19 Annex D, Table D.1). */
typedef enum {
    URDOS_RFM_COMPACT = 1,
    URDOS_RFM_AUTOMATIC, /* "expanded data format or automatic data format detection": taken as the latter */
    URDOS_RFM_RFU
} urdos_rfm_tar_format;

/*
 * X(first, last, name, format): the Remote File Management rows of TS 101 220 v19 Table D.1 whole (7 rows, 9
 * ranges). The TAR decides the format of the data only; the instance's own adfRFMAccess decides its file system.
 */
#define URDOS_RFM_TAR_TABLE(X)                                                 \
    X(0xB00000u, 0xB00000u, UICC_COMPACT, URDOS_RFM_COMPACT)                   \
    X(0xB00002u, 0xB0000Fu, UICC_COMPACT_2, URDOS_RFM_COMPACT)                 \
    X(0xB00010u, 0xB0001Fu, SIM_COMPACT, URDOS_RFM_COMPACT)                    \
    X(0xB00001u, 0xB00001u, ADF_COMPACT, URDOS_RFM_COMPACT)                    \
    X(0xB00020u, 0xB0011Fu, ADF_COMPACT_2, URDOS_RFM_COMPACT)                  \
    X(0xB00120u, 0xB0012Fu, UICC_EXPANDED, URDOS_RFM_AUTOMATIC)                \
    X(0xB00130u, 0xB0013Fu, SIM_EXPANDED, URDOS_RFM_AUTOMATIC)                 \
    X(0xB00140u, 0xB001FFu, ADF_EXPANDED, URDOS_RFM_AUTOMATIC)                 \
    X(0xB00200u, 0xB0FFFFu, RFU, URDOS_RFM_RFU)

/*
 * X(name, command, taken): TS 102 226 v19 Table 7.1 whole, 19 rows, and what a command
 * session does with each: taken, or answered '6D 00'. The five PIN commands, optional in the
 * table, are taken: TS 103 481 v16.6 performs them in test cases 6.4.1.6 to 6.4.1.8 and
 * 6.4.2.6 to 6.4.2.8, mandatory for this card. CREATE, DELETE and RESIZE FILE (TS 102 222
 * v17.1) are taken, under the administrative access domains. Any command that is not in the
 * table is answered '6D 00' too; GET RESPONSE is taken in the compact format (clause 5.1.1).
 */
#define URDOS_RFM_COMMAND_TABLE(X)                                      \
    X("SELECT", URDOS_CMD_SELECT, true)                                  \
    X("UPDATE BINARY", URDOS_CMD_UPDATE_BINARY, true)                    \
    X("UPDATE RECORD", URDOS_CMD_UPDATE_RECORD, true)                    \
    X("SEARCH RECORD", URDOS_CMD_SEARCH_RECORD, true)                    \
    X("INCREASE", URDOS_CMD_INCREASE, true)                              \
    X("VERIFY PIN", URDOS_CMD_VERIFY_PIN, true)                          \
    X("CHANGE PIN", URDOS_CMD_CHANGE_PIN, true)                          \
    X("DISABLE PIN", URDOS_CMD_DISABLE_PIN, true)                        \
    X("ENABLE PIN", URDOS_CMD_ENABLE_PIN, true)                          \
    X("UNBLOCK PIN", URDOS_CMD_UNBLOCK_PIN, true)                        \
    X("DEACTIVATE FILE", URDOS_CMD_DEACTIVATE_FILE, true)                \
    X("ACTIVATE FILE", URDOS_CMD_ACTIVATE_FILE, true)                    \
    X("READ BINARY", URDOS_CMD_READ_BINARY, true)                        \
    X("READ RECORD", URDOS_CMD_READ_RECORD, true)                        \
    X("CREATE FILE", URDOS_CMD_CREATE_FILE, true)                        \
    X("DELETE FILE", URDOS_CMD_DELETE_FILE, true)                        \
    X("RESIZE FILE", URDOS_CMD_RESIZE_FILE, true)                        \
    X("SET DATA", URDOS_CMD_SET_DATA, true)                              \
    X("RETRIEVE DATA", URDOS_CMD_RETRIEVE_DATA, true)

/*
 * X(name, type, immediate, error, byte, bit): TS 102 226 v19 Table 5.5 (Immediate Action: DISPLAY TEXT, PLAY TONE,
 * REFRESH, 3/3) and Table 5.9 (Error Action: DISPLAY TEXT, PLAY TONE, 2/2) whole as one table: each command, whether
 * each of the two allows it, and the bit of the TERMINAL PROFILE that offers it (TS 102 223 v18.3 clause 5.2, byte 3).
 * Bit n of urdos_rfm_actions_issued is row n.
 */
#define URDOS_RFM_ACTION_TABLE(X)                                                \
    X("DISPLAY TEXT", 0x21u, true, true, 3u, 1u)                                \
    X("PLAY TONE", 0x20u, true, true, 3u, 5u)                                   \
    X("REFRESH", 0x01u, true, false, 3u, 8u)

/*
 * X(mode, name, byte, bit): the REFRESH modes of TS 102 223 v18.3 clause 8.6 whole, '00' to '0A' ('0B' to 'FF' are
 * reserved: not performable), each with the bit of the profile it needs besides byte 3 bit 8 (clause 5.2: byte 30 b4
 * and b8 for the two modes reserved by 3GPP, byte 34 b6, byte 35 b4), byte 0 when none.
 */
#define URDOS_RFM_REFRESH_MODES(X)                                               \
    X(0x00u, NAA_INITIALIZATION_AND_FULL_FILE_CHANGE_NOTIFICATION, 0u, 0u)      \
    X(0x01u, FILE_CHANGE_NOTIFICATION, 0u, 0u)                                  \
    X(0x02u, NAA_INITIALIZATION_AND_FILE_CHANGE_NOTIFICATION, 0u, 0u)           \
    X(0x03u, NAA_INITIALIZATION, 0u, 0u)                                        \
    X(0x04u, UICC_RESET, 0u, 0u)                                                \
    X(0x05u, NAA_APPLICATION_RESET, 0u, 0u)                                     \
    X(0x06u, NAA_SESSION_RESET, 0u, 0u)                                         \
    X(0x07u, STEERING_OF_ROAMING, 30u, 4u)                                      \
    X(0x08u, STEERING_OF_ROAMING_FOR_I_WLAN, 30u, 8u)                           \
    X(0x09u, EUICC_PROFILE_STATE_CHANGE, 34u, 6u)                               \
    X(0x0Au, APPLICATION_UPDATE, 35u, 4u)

/*
 * X(type, destination): TS 102 223 v18.3 clause 10 for the commands of URDOS_RFM_ACTION_TABLE, whole for them:
 * "Only certain types of commands can be issued with certain device identities" (DISPLAY TEXT: UICC to Display,
 * PLAY TONE: UICC to Earpiece, REFRESH: UICC to Terminal). An action whose Device identities name another
 * source than the UICC or another destination is not performable, as one the profile does not offer is.
 */
#define URDOS_RFM_ACTION_DEVICE_TABLE(X)                                         \
    X(0x21u, 0x02u)                                                             \
    X(0x20u, 0x03u)                                                             \
    X(0x01u, 0x82u)

/*
 * X(mode, name, issued): TS 31.111 v19.4 clause 6.4.7.1 (EF IMSI) and 6.4.7.7 (EF SUPI_NAI) whole, 7 rows each,
 * the same seven: the four modes that "shall not be used if an EFIMSI is changed, as the behaviour of the UE is
 * unpredictable", and the three whose "Normal ... procedure is carried out". A script that changed either file
 * has its REFRESH of the four dropped (this card's reading: no other mode put in its place).
 */
#define URDOS_RFM_IDENTITY_REFRESH_TABLE(X)                                      \
    X(0x03u, USIM_INITIALIZATION, false)                                        \
    X(0x01u, FILE_CHANGE_NOTIFICATION, false)                                   \
    X(0x02u, USIM_INITIALIZATION_AND_FILE_CHANGE_NOTIFICATION, false)           \
    X(0x00u, USIM_INITIALIZATION_AND_FULL_FILE_CHANGE_NOTIFICATION, false)      \
    X(0x04u, UICC_RESET, true)                                                  \
    X(0x05u, USIM_APPLICATION_RESET, true)                                      \
    X(0x06u, THREE_G_SESSION_RESET, true)
/*
 * X(naa, df, ef, name): the files whose change the card answers with a REFRESH of File Change Notification
 * ('01') naming them, unless the script owes one that covers them: TS 31.102 v19.5 Annex A NOTE 3 (EF UICCIARI, "shall")
 * and NOTE 5 (EF Routing_Indicator, "shall", with TS 31.111 v19.4 clause 6.4.7.6); TS 31.103 v19 Annex A NOTE 2
 * (the ISIM's EF UICCIARI, "shall") and NOTE 1 (EF IMPI, IMPU, DOMAIN, P-CSCF, IMSConfigData, "should", built).
 * `df` the DF of the ADF that holds the EF, 0 for the ADF itself. 8 rows. Not here: EF IMSI and EF SUPI_NAI (TS
 * 31.102 Annex A NOTES 1 and 6, "should"): after their change TS 31.111 6.4.7.1 and 6.4.7.7 forbid the notification
 * modes, and the REFRESH that reinitialises the USIM belongs with NOTE 1's update of the LOCI files (a NEW row).
 */
#define URDOS_RFM_NAA_USIM 1u
#define URDOS_RFM_NAA_ISIM 2u
#define URDOS_RFM_NOTIFY_FILE_TABLE(X)                                           \
    X(URDOS_RFM_NAA_USIM, 0x0000u, 0x6FE7u, USIM_UICCIARI)                      \
    X(URDOS_RFM_NAA_USIM, 0x5FC0u, 0x4F0Au, USIM_ROUTING_INDICATOR)             \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6FE7u, ISIM_UICCIARI)                      \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6F02u, ISIM_IMPI)                          \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6F04u, ISIM_IMPU)                          \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6F03u, ISIM_DOMAIN)                        \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6F09u, ISIM_P_CSCF)                        \
    X(URDOS_RFM_NAA_ISIM, 0x0000u, 0x6FF8u, ISIM_IMS_CONFIG_DATA)

/* Whether a script that changed EF IMSI or EF SUPI_NAI may be followed by REFRESH in `mode`: a row's `issued`, or no row. */
bool urdos_rfm_identity_refresh_allowed(uint8_t mode);

/*
 * X(value, name, rfm, ram, first, kept): the Script Chaining Value of TS 102 226 v19 clause 5.2.1.4 (Table 5.9a) whole, 4
 * values: whether RFM and RAM take it, whether it starts a chain, and whether its chain is kept across a card reset.
 */
#define URDOS_RFM_CHAINING_VALUE_TABLE(X)                                        \
    X(0x01u, FIRST_DELETE_ON_RESET, true, true, true, false)                    \
    X(0x11u, FIRST_KEEP_ACROSS_RESET, true, false, true, true)                  \
    X(0x02u, SUBSEQUENT_MORE, true, true, false, false)                         \
    X(0x03u, SUBSEQUENT_LAST, true, true, false, false)
/*
 * X(value, name): the Script Chaining Result Value of Table 5.16 whole, 3
 * values ("other values" none). '03' answers a chain whose context would
 * have to outlive a card reset ('11'): the card keeps the chain in RAM only.
 */
#define URDOS_RFM_CHAINING_RESULT_TABLE(X)                                       \
    X(0x01u, NO_PREVIOUS_SCRIPT)                                                \
    X(0x02u, NOT_SUPPORTED_BY_THIS_APPLICATION)                                 \
    X(0x03u, UNABLE_TO_PROCESS)

#define URDOS_RFM_ISSUE_DISPLAY_TEXT 0x01u
#define URDOS_RFM_ISSUE_PLAY_TONE 0x02u
#define URDOS_RFM_ISSUE_REFRESH 0x04u
/* REFRESH in a mode outside URDOS_CAT_REFRESH_MODES, the two of SGP.32 v1.3 Annex A.2 Table 30. */
#define URDOS_RFM_ISSUE_REFRESH_ANY_MODE 0x08u
#define URDOS_RFM_ISSUE_ALL 0x0Fu

/*
 * Which commands of the table the card issues for a script: a datum of the build, as
 * urdos_ota_receivers is; by default all of them, REFRESH in every mode, each only as a script's action
 * and only where the terminal's profile offers it (urdos_rfm_action_offered). URDOS_RFM_ISSUE_REFRESH
 * alone gives REFRESH in the two modes of SGP.32 v1.3 Annex A.2 Table 30; the tests set it too.
 */
extern uint8_t urdos_rfm_actions_issued;

/*
 * Whether the card issues `type` with `qualifier` for an Immediate Action (immediate) or an
 * Error Action: a row of the table that allows it, issued by the build, and for REFRESH a mode
 * of URDOS_RFM_REFRESH_MODES, one of URDOS_CAT_REFRESH_MODES unless the build issues any.
 */
bool urdos_rfm_action_allowed(uint8_t type, uint8_t qualifier, bool immediate);
/* Whether the terminal's profile offers it now: its bit of byte 3, and for REFRESH the bit of its mode. */
bool urdos_rfm_action_offered(const urdos_card *card, uint8_t type, uint8_t qualifier);

/* The format of a TAR: compact in a compact row, else automatic detection (an RFU row and any TAR outside them included). */
urdos_rfm_tar_format urdos_rfm_format_of(const uint8_t tar[3]);

/* Whether an access domain grants a key reference, and ALWays (the access condition of '90'), for a file in an ADF or not. */
bool urdos_rfm_grants_key(const urdos_access_domain *domain, uint8_t key_ref, bool in_adf);
bool urdos_rfm_grants_always(const urdos_access_domain *domain);

/* A command session as the card's access checks see it (core/src/files.c). */
typedef struct urdos_rfm_session {
    const urdos_rfm *instance;
    urdos_node adf; /* the instance's ADF, URDOS_NODE_NONE for the UICC's file system */
    /*
     * The command being run is CREATE FILE, DELETE FILE or RESIZE FILE: its conditions are judged with the instance's
     * administrative access domains, uiccAdminAccessDomain and adfAdminAccessDomain (TCA v2.3.1 clause 8.8).
     */
    bool administrative;
    /*
     * The terminal's selection the session put aside, and the one its channel keeps, both given back
     * at the end: a DELETE FILE or RESIZE FILE of the script reaches them as it reaches the channels.
     */
    urdos_selection *terminal;
    urdos_selection *slot;
} urdos_rfm_session;

/* The receiving application of the secured packets (urdos/ota.h) that an RFM instance of the store is. */
typedef struct {
    urdos_ota_receiver base; /* first: the callbacks find the rest from it */
    urdos_rfm instance;
    /* The profile's MNO-SD as a receiving application (urdos_rfm_domain_receiver_find): its commands are Table 8.1's. */
    bool domain;
    /*
     * The domain whose SCP80 key sets and counters open the packet: an RFM instance's own domain;
     * for a domain, itself or its closest ascendant with a key set (GP UICC Configuration v2.0,
     * TS 102 226 v19 clause 6.1 NOTE); URDOS_RFM_NO_KEY_DOMAIN when none has one.
     */
    uint8_t key_domain;
    /*
     * The string is trusted and processed by the target (3.1.2.1.3): the key domain is the target or its directly
     * associated domain; a farther one leaves the commands with no Security Level (their SCP03 inside the packet: C15).
     */
    bool trusted;
} urdos_rfm_receiver;

/*
 * X(TAR, name, format): TS 101 220 v19 Table D.1, its rows of the Issuer Security Domain,
 * which the MNO-SD of the enabled profile is to the network: '00 00 00' in the compact
 * format, 'B2 01 00' in the expanded one or by automatic detection (TS 102 226 v19 clause 5).
 */
#define URDOS_DOMAIN_TAR_TABLE(X)                                \
    X(0x000000u, ISD_COMPACT, URDOS_RFM_COMPACT)                 \
    X(0xB20100u, ISD_EXPANDED, URDOS_RFM_AUTOMATIC)

/*
 * X(name, INS, P3 is Le in the compact format): TS 102 226 v19 Table 8.1 whole, 9 rows, the commands of a remote
 * application management session (core/src/rfm.c gives each its handler or '6D 00'). GET DATA is a case 2
 * command but for the menu parameters of P1 P2 'FF 1F' and 'FF 20' (clause 8.2.1.7.0), where it is a case 4 one.
 */
#define URDOS_RAM_COMMAND_TABLE(X)                \
    X(DELETE, 0xE4u, false)                       \
    X(SET_STATUS, 0xF0u, false)                   \
    X(INSTALL, 0xE6u, false)                      \
    X(LOAD, 0xE8u, false)                         \
    X(PUT_KEY, 0xD8u, false)                      \
    X(GET_STATUS, 0xF2u, false)                   \
    X(GET_DATA_CASE_2, 0xCAu, true)               \
    X(GET_DATA_CASE_4, 0xCAu, false)              \
    X(STORE_DATA, 0xE2u, false)

typedef enum {
#define URDOS_RAM_ENUM(name, ins, le) URDOS_RAM_##name,
    URDOS_RAM_COMMAND_TABLE(URDOS_RAM_ENUM)
#undef URDOS_RAM_ENUM
    URDOS_RAM_COUNT
} urdos_ram_command;

/* The row of Table 8.1 a command is, URDOS_RAM_COUNT for none; and whether its P3 is Le (a case 2 command). */
urdos_ram_command urdos_ram_command_of(uint8_t ins, uint8_t p1, uint8_t p2);
bool urdos_ram_p3_is_le(urdos_ram_command c);

/*
 * Row A233. X(name, CLA, INS): TS 102 226 v19 Table 9.1 whole, 1 row, which "extends the command tables defined in clauses
 * 7 and 8 for applications supporting BIP and/or CAT_TP" (clause 9.2.0): a table of its own beside Table 8.1, taken in the
 * MNO-SD's command session (the ISD of TS 103 481 v16.6 6.6.2.3) and in the Multiplexing Application's at
 * URDOS_RFM_MULTIPLEXING_TAR, whose command it alone is (clause 9.2.3); an RFM instance's session does not take it. Its
 * data field is Lc's; its answer is urdos_bip_push's (urdos/bip.h), the final one by the Proof of Receipt (core/src/ota.c).
 */
#define URDOS_PUSH_COMMAND_TABLE(X) X(PUSH, 0x80u, 0xECu)
/* TS 101 220 v19 Table D.1 (page 27): the Multiplexing Application, "automatic data format detection". */
#define URDOS_RFM_MULTIPLEXING_TAR 0xB20200u
/* Whether INS is a row of Table 9.1, and the class that row gives it. */
bool urdos_push_command_of(uint8_t ins, uint8_t *cla);
/* The octet after the TAR in an AID: "Bytes 13-15 of the SD instance AID" (TCA v3.4.1 clause 8.6.5; clause 8.8 the same for RFM). */
#define URDOS_SD_AID_TAR_END 15u
/*
 * The receiver of the MNO-SD at a TAR of URDOS_DOMAIN_TAR_TABLE, or of a supplementary domain at the TAR its AID
 * holds; false for another TAR, or one whose domain is not selectable. At URDOS_RFM_MULTIPLEXING_TAR, where no
 * supplementary domain is, the Multiplexing Application with the MNO-SD's keys, whose session takes PUSH alone (A233).
 */
bool urdos_rfm_domain_receiver_find(const urdos_fs *fs, const uint8_t tar[3], urdos_rfm_receiver *out);

/*
 * The receiver of the RFM instance of a TAR: its key sets are its security domain's (key '01' the KIc, key '02' the KID,
 * AES only), its counter the key set's, its minimum security level the instance's MSL as the Minimum SPI1. False for no
 * instance of that TAR.
 */
/*
 * The KIc (key '01') and KID (key '02') of an SCP80 key set as urdos_ota_keys: AES
 * keys, or triple DES keys (Table 11-16 '80') with kic_tdea and kid_tdea set and a
 * checksum of the whole block (8); a key of another type, or no set (NULL), leaves
 * its length 0. Every receiver of the store and the ISD-R take theirs through it.
 */
void urdos_ota_keys_from_set(const urdos_sd_keyset *set, urdos_ota_keys *out);
bool urdos_rfm_receiver_find(const urdos_fs *fs, const uint8_t tar[3], urdos_rfm_receiver *out);
/*
 * A toolkit applet at `tar` as the receiving application of a formatted message (TS 31.130 v19.2.0
 * clause 6.2): the packet is opened with the SCP80 key sets and per-TAR counters of the applet's
 * associated security domain `aid` (or its closest ascendant with a key set, as for a domain), held
 * to the applet's own Minimum Security Level `msl` (0 or 2 octets). Its process is the caller's.
 * False when the domain is not a selectable one of `fs`, or no domain above it has a key set.
 */
bool urdos_rfm_applet_receiver(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, const uint8_t tar[3], const uint8_t *msl,
                               uint8_t msl_len, urdos_rfm_receiver *out);

/*
 * Runs a command script for an RFM instance: `tar` is the TAR the packet named (its format), `script` the secured
 * packet's message; the additional response data goes to `answer`, at most `cap` octets (urdos/ota.h).
 */
void urdos_rfm_run(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], const uint8_t *script, uint16_t len,
                   uint8_t *answer, uint16_t cap, uint16_t *answer_len);
/*
 * The command session of a secured packet to a domain of the platform's file system (the ISD-R's record,
 * urdos/sd_isdr.h): `instance->sd` its index there, `key_domain` the domain whose SCP80 keys opened it.
 */
void urdos_rfm_run_platform_domain(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], uint8_t key_domain,
                                   const uint8_t *script, uint16_t len, uint8_t *answer, uint16_t cap, uint16_t *answer_len);

/*
 * A command session of an Administration Session over HTTP (GP Amendment B v1.2 clause 3.6; TS 102 226 v19 clauses 7.4,
 * 8.3): the expanded format always ("Expanded Remote command structure format as defined in [102 226] shall be used",
 * clause 3.4.2), protected by the PSK TLS session in the place of a secured packet: its security level (clause 3.3.3.1,
 * the bits of urdos/scp03.h) and the SCP81 key set whose DEK deciphers sensitive data (clause 3.9.3).
 */
typedef struct {
    uint8_t level;
    uint8_t domain;
    uint8_t kvn;
    uint8_t kid;
} urdos_rfm_https;

/* A string for a security domain's RAM session (`ram`, the instance urdos_rfm_domain_instance made) or an RFM instance's. */
void urdos_rfm_run_https(urdos_card *card, const urdos_rfm_https *https, const urdos_rfm *instance, bool ram, const uint8_t *script,
                         uint16_t len, uint8_t *answer, uint16_t cap, uint16_t *answer_len);
/* The domain of an index as a receiving application: its AID and index; false when it is not there or not selectable. */
bool urdos_rfm_domain_instance(const urdos_fs *fs, uint8_t index, urdos_rfm *out);

#endif
