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

/* UrdOS: declarations shared inside the core. */
#ifndef URDOS_INTERNAL_H
#define URDOS_INTERNAL_H

#include "urdos/access.h"
#include "urdos/card.h"
#include "urdos/cla.h"
#include "urdos/ins.h"

/* A command as its handler sees it. */
typedef struct urdos_command {
    uint8_t cla;
    uint8_t ins;
    uint8_t p1;
    uint8_t p2;
    /* The fifth byte of the header, when the APDU has one. */
    bool has_p3;
    uint8_t p3;
    /* Command data, when the APDU carries any. */
    const uint8_t *data;
    uint16_t data_len;
} urdos_command;

/* Response data of the command being processed. */
typedef struct urdos_response {
    uint8_t *buf; /* URDOS_RESPONSE_MAX bytes */
    uint16_t len;
} urdos_response;

typedef urdos_sw urdos_handler(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/* How the fifth header byte of a command is read (clause 7.3.1.1): as Lc or as Le. */
typedef enum {
    URDOS_P3_IS_LC = 0,
    URDOS_P3_IS_LE,
    /* Le when the command returns data, and a header alone when it returns none: MANAGE CHANNEL opens with Le and closes without, STATUS with P2 = '0C' returns nothing. */
    URDOS_P3_IS_LE_OR_ABSENT,
    /* RETRIEVE DATA (clause 11.3.1.2): Lc for a first block, which brings the tag, and Le for a next or a repeated one (P2 b8 clear). */
    URDOS_P3_IS_LC_ON_FIRST_BLOCK,
    /* MANAGE SECURE CHANNEL (clause 11.1.20.1, Table 11.21b): Le for a block of response data (P2 b6 set), Lc for one of command data. */
    URDOS_P3_IS_LE_ON_RESPONSE_BLOCK,
    /*
     * TRANSACT DATA (clause 11.1.21.2, Table 11.30): Lc when P1 b3 says the command contains data, else Le; a header alone
     * for a session abort (P1 b2), "a case 1 command".
     */
    URDOS_P3_BY_SESSION_CONTROL,
    /*
     * AUTHENTICATE with the odd code (clause 11.1.16.2, Table 11.18a): Lc for a block of authentication
     * data, Le for one of the response (P1 b6 set). Named apart from MANAGE SECURE CHANNEL's rule (P2 b6).
     */
    URDOS_P3_IS_LE_ON_P1_RESPONSE_BLOCK
} urdos_p3_use;

/* How a command's fifth byte is read: Le, or Lc. */
bool urdos_p3_is_le(uint8_t p3_use, uint8_t p2);
/* The same with P1, which TRANSACT DATA and the odd AUTHENTICATE need. */
bool urdos_p3_is_le_header(uint8_t p3_use, uint8_t p1, uint8_t p2);
/* The header alone is a whole command (MANAGE CHANNEL closing, STATUS with nothing to return, TRANSACT DATA aborting). */
bool urdos_p3_may_be_absent(uint8_t p3_use);

typedef struct {
    urdos_handler *handler; /* NULL: the instruction is not in this build */
    uint8_t p3_use;         /* urdos_p3_use */
} urdos_cmd_impl;

extern const urdos_cmd_impl urdos_cmd_impls[URDOS_CMD_COUNT];

urdos_handler urdos_cmd_select;
urdos_handler urdos_cmd_status;
urdos_handler urdos_cmd_read_binary;
urdos_handler urdos_cmd_read_record;
urdos_handler urdos_cmd_search_record;
urdos_handler urdos_cmd_update_binary;
urdos_handler urdos_cmd_update_record;
urdos_handler urdos_cmd_verify_pin;
urdos_handler urdos_cmd_change_pin;
urdos_handler urdos_cmd_disable_pin;
urdos_handler urdos_cmd_enable_pin;
urdos_handler urdos_cmd_unblock_pin;
urdos_handler urdos_cmd_get_response;
urdos_handler urdos_cmd_terminal_capability;
urdos_handler urdos_cmd_store_data;
/* GET DATA at the keyless ISD-R and the ECASD without its EUM key set (core/src/isdr.c). */
urdos_handler urdos_isdr_get_data;
urdos_handler urdos_cmd_terminal_profile;
urdos_handler urdos_cmd_retrieve_data;
urdos_handler urdos_cmd_set_data;
/* A158: RETRIEVE DATA with P3/Le '00' in a command session, to the end of the object (core/src/cmd_data.c). */
urdos_sw urdos_retrieve_data_all(urdos_card *card, const urdos_command *cmd, uint8_t *out, size_t cap, size_t *len);

/* The current tag pointer of a selection is undefined (clause 11.3.0): any transfer on it is over. */
void urdos_tag_pointer_clear(urdos_selection *sel);
/*
 * Row A169: the same where a command of the terminal or of an RFM string ends a SET DATA transfer that is not complete (clause
 * 11.3.0: "Any interleaved command that modifies the current EF or the current tag pointer shall abort an uncompleted data
 * object transfer"): its object is no longer available, and the abort is noted for EVENT_EXTERNAL_FILE_UPDATE and
 * EVENT_REMOTE_FILE_UPDATE (TS 102 241 v18.1 clause 6.2, NOTE 2 (3); core/src/file_events.c).
 */
void urdos_tag_pointer_end(urdos_card *card, urdos_selection *sel);
/*
 * The channels whose SET DATA is still writing an object of the file that holds `ef`'s content,
 * bit n for channel n; the channel of this command only when `with_this_channel`.
 */
uint32_t urdos_bertlv_writers(const urdos_card *card, urdos_node ef, bool with_this_channel);
urdos_handler urdos_cmd_envelope;
urdos_handler urdos_cmd_fetch;
urdos_handler urdos_cmd_terminal_response;
/* The secure channel of TS 102 484 v11.2 (core/src/sc484.c, core/src/sc484_data.c). */
urdos_handler urdos_cmd_manage_secure_channel;
urdos_handler urdos_cmd_transact_data;
urdos_handler urdos_cmd_authenticate;
urdos_handler urdos_cmd_authenticate_odd;
urdos_handler urdos_cmd_deactivate_file;
urdos_handler urdos_cmd_create_file;
urdos_handler urdos_cmd_delete_file;
urdos_handler urdos_cmd_resize_file;
urdos_handler urdos_cmd_activate_file;
urdos_handler urdos_cmd_increase;
urdos_handler urdos_cmd_manage_channel;
urdos_handler urdos_cmd_get_challenge;
urdos_handler urdos_cmd_get_identity;

/*
 * What the two commands of a network access application ask first (core/src/cmd_authenticate.c):
 * a USIM is selected and the current directory is its ADF or below; the user is verified as its
 * PIN status says; a service of its EF.UST is available.
 */
bool urdos_usim_in_use(const urdos_card *card, urdos_node *adf);
bool urdos_naa_user_verified(const urdos_card *card, urdos_node adf);
bool urdos_naa_service(const urdos_card *card, urdos_node adf, unsigned service);
/*
 * AUTHENTICATE with the odd instruction code for an SSIM (core/src/ssim.c): TS 31.105 v19.2 clause
 * 7.2 with the chain of TS 102 221 v18.4 clause 11.1.16. The odd instruction's dispatch is row C7's.
 */
urdos_sw urdos_ssim_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
/*
 * EAP Authenticate with the even instruction code in a DF EAP (TS 102 310 v9.1 clause 6.1,
 * core/src/eap.c), where AUTHENTICATE gives the command when the current directory is a DF EAP.
 */
urdos_sw urdos_eap_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/* The service tables: TS 31.102 v19.5 clause 4.2.8 (EF UST) and TS 31.103 v19 clause 4.2.7 (EF IST), one bit per service, service 1 in b1 of the first byte. */
#define URDOS_FID_UST 0x6F38u
#define URDOS_FID_IST 0x6F07u

/* The network access application an ADF is, by the application code of its name (core/src/services.c). */
typedef enum {
    URDOS_NAA_OTHER = 0,
    URDOS_NAA_USIM,
    URDOS_NAA_ISIM,
    /* '100A', the HPSIM of TS 31.104 v19.0.0 (urdos/hpsim.h); it has no service table. */
    URDOS_NAA_HPSIM
} urdos_naa;
urdos_naa urdos_naa_of(const urdos_fs *fs, urdos_node adf);

/*
 * Random bytes for a command (at most URDOS_RANDOM_REQUEST_MAX). The first call in a card
 * session instantiates the generator and writes the next seed in the command's transaction.
 * '6F 00' without a seed on the storage or when the port's source failed; '64 00' when the
 * next seed could not be written, and no generator is left then.
 */
urdos_sw urdos_card_random(urdos_card *card, uint8_t *out, size_t len);

/* Logical channels (clauses 8.7 and 10.3). */
bool urdos_channel_is_open(const urdos_card *card, uint8_t channel);
/* The command in hand is on this channel: its selection becomes card->sel. */
void urdos_channel_enter(urdos_card *card, uint8_t channel);
/* Activation and reset: only the basic channel is open. */
void urdos_channels_reset(urdos_card *card);
/*
 * Clause 8.8: a file that is not shareable and is the current file of one channel is for no
 * other. True when `file` is such a file on a channel other than the one of the command in
 * hand: its current directory, its current EF (or another name of the same content), or the
 * ADF of its application. The answer to the access is then '69 85'.
 */
bool urdos_exclusive_elsewhere(const urdos_card *card, urdos_node file);

/* A path of file identifiers from a directory (clause 8.4.2); from the MF it may begin with '7FFF'. */
urdos_node urdos_file_by_path(const urdos_card *card, urdos_node from, const uint8_t *data, uint16_t len, bool from_mf);
/* The access condition a rule gives an instruction by its code (AM_DO tag '84'), as urdos_access_check for an access mode. */
urdos_sw urdos_access_check_ins(const urdos_card *card, urdos_node file, uint8_t ins);

/*
 * Why a row of Table 10.5 has no handler. Every row has a handler or one of these: there is
 * no command the build has no word on. tests/test_card.c enumerates the 33 rows.
 */
typedef enum {
    URDOS_ABSENT_NO = 0,         /* the command is in this build */
    URDOS_ABSENT_TLV_CONTEXT,    /* AUTHENTICATE with the odd code: no security context with TLV data is built */
    /*
     * MANAGE LSI: the LSE base's, above the card (TS 102 221 v18.4 clause 7.0: clause 7 applies to the LSE base;
     * core/src/cmd_lsi.c); a card with no base offers no LSIs in its ATR (Table 6.7 b1 clear) and answers '6D 00'
     */
    URDOS_ABSENT_LSE_BASE,
    /* EXCHANGE CAPABILITIES: an SSP command (ETSI TS 103 666-1, not in the library); this card is a UICC, clause 11.1.24 */
    URDOS_ABSENT_NOT_SSP
    /* (MANAGE SECURE CHANNEL and TRANSACT DATA: built, core/src/sc484.c and sc484_data.c.) */
} urdos_absent;

extern const uint8_t urdos_cmd_absent[URDOS_CMD_COUNT];

/* True when the card has a file system with an MF to work on. */
bool urdos_card_has_files(const urdos_card *card);
/* card.c: the card's file system mounted on the slot the registry names now; false: the card has no files. */
bool urdos_card_mount_current(urdos_card *card);
/* card.c: what follows a change of the enabled profile once it is committed (SGP.22 v2.7 clauses 5.7.16, 5.7.17). */
void urdos_card_after_switch(urdos_card *card);
/* card.c: after a REFRESH in "eUICC Profile State Change" mode carried out (TS 102 223 v18.3 clause 6.4.7). */
void urdos_card_after_refresh(urdos_card *card);
/* isdr.c: the ISD-R's REFRESH ended, performed or not (toolkit.c, its owner being the runtime). */
void urdos_isdr_refresh_ended(urdos_card *card, bool performed, uint8_t mode);
/* isdr.c: REFRESH to the terminal for a change of profiles, in the mode it offers; false when it offers none. */
bool urdos_isdr_issue_refresh(urdos_card *card);
/* isdr.c: a memory reset begun and not ended; its work carried on in the transaction that is open (true: done). */
bool urdos_isdr_reset_pending(const urdos_card *card);
bool urdos_isdr_reset_continue(urdos_card *card);
/* card.c: a transaction of the card's own on its platform (urdos_card_own_begin), and its end, kept when `ok`. */
bool urdos_card_own_begin(urdos_card *card, bool *seeded);
bool urdos_card_own_commit(urdos_card *card, bool seeded, bool ok);
/* isdr.c: EUICCInfo2 as GetEUICCInfo2 answers it, with `scratch` for the CI keys (AuthenticateServer puts it into euiccSigned1). */
/* The PPRs EUICCInfo2's forbiddenProfilePolicyRules names (SGP.22 v2.7 clause 5.7.8): those no rule of the RAT names,
 * and PPR1 while an Operational Profile is installed; bit n as 1 << n. `buffer` (URDOS_RAT_OCTETS_MAX at least) holds the
 * table while it is read; a table that does not read forbids both. */
uint32_t urdos_isdr_forbidden_pprs(const urdos_card *card, uint8_t *buffer, size_t cap);
/* Whether a profile of class operational is installed in another slot than `except` (URDOS_PROFILE_SLOT_NONE for none). */
#define URDOS_PROFILE_SLOT_NONE 0xFFFFu
bool urdos_isdr_operational_installed(const urdos_card *card, uint16_t except);
/* `extensions`: with urdosExtensions (GetEUICCInfo2's answer, not euiccSigned1's). */
bool urdos_isdr_euicc_info2(urdos_card *card, uint8_t *scratch, size_t scratch_len, uint32_t forbidden_pprs, bool extensions, urdos_der_out *out);
/*
 * rsp_session.c: the one-time key pair of PrepareDownload on `curve`, the private key drawn from `draw` (which also
 * blinds the multiplication) by BSI TR-03111 v2.1 clause 4.1.1's Algorithm 1: a draw kept when it is in 1 to n - 1, at
 * most OT_DRAWS_MAX (64) draws; false when every draw missed or `draw` failed, the private key wiped.
 */
bool urdos_rsp_one_time_key(urdos_rsp_curve curve, urdos_bytes_source *draw, void *context, uint8_t private_key[URDOS_RSP_PRIVATE_LEN],
                            uint8_t public_key[URDOS_RSP_PUBLIC_LEN]);
/* isdr.c: the card's random numbers as the bytes that blind a point multiplication (urdos/rsp_pki.h). */
bool urdos_isdr_blind(void *context, uint8_t *out, size_t len);
/* rsp_session.c: the ES10b functions of an RSP session, dispatched by isdr.c; the package's commands, taken before STORE DATA collects them. */
urdos_sw urdos_rsp_get_challenge(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_authenticate_server(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_prepare_download(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_cancel_session(urdos_card *card, size_t request_len, urdos_der_out *out);
/* rsp_session.c: the ES10 functions of SGP.22 v3.1 (clauses 5.7.24, 5.7.26 to 5.7.29), dispatched by isdr.c. */
urdos_sw urdos_rsp_verify_smds_response(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_prepare_device_change(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_verify_device_change(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_verify_smdp_response(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_rsp_verify_profile_recovery(urdos_card *card, size_t request_len, urdos_der_out *out);
/* LoadCRL of SGP.22 v2.7 clause 5.7.12 (core/src/rsp_session.c). */
urdos_sw urdos_rsp_load_crl(urdos_card *card, size_t request_len, urdos_der_out *out);
/* Whether this command is the package's: false for any other, which STORE DATA then takes as it takes every request. */
/*
 * SELECT [by name] of a security domain of the enabled profile (urdos/domain.h): P2 '00' searches from the start, P2
 * '02' from the entry after the domain selected on this channel (from the start when it is the ISD-R, the ECASD or
 * none, which come before). A full or partial match of five octets or more. `*domain` says whether the command was the
 * domains' at all: false leaves it to the file system. The answer is the FCI of GPCS v2.4 Table 11-82.
 */
urdos_sw urdos_domain_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *domain);
/* The SCP03 session bound to a channel (NULL for none), and its end: one channel's, or every one at a reset. */
urdos_scp03 *urdos_domain_session_of(urdos_card *card, uint8_t channel);
/* The same lookup on a card that is not written to; NULL for none. */
const urdos_scp03 *urdos_domain_session_peek(const urdos_card *card, uint8_t channel);
/*
 * The key set of (domain, P1) of the profile's file system as a domain's session takes it (P1 '00' the
 * Default Key Set: DGI '7F0D''s version, else the lowest complete SCP03 one), never another domain's;
 * and the Key Diversification Data of a profile's domain (DGI '00CF' when written, else the AID's last
 * two octets and the ICCID's last eight). For the LwM2M Bootstrap application (core/src/lwm2m_boot.c).
 */
bool urdos_domain_key_set(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version);
void urdos_domain_diversification(const urdos_card *card, uint8_t domain, uint8_t out[URDOS_SCP03_DIVERSIFICATION]);
void urdos_domain_session_end(urdos_card *card, uint8_t channel);
void urdos_domain_session_end_all(urdos_card *card);
urdos_handler urdos_cmd_initialize_update;

/*
 * A command of a security domain of the profile and how it reached the domain: by an SCP03 session on a logical
 * channel, or in a secured packet to the domain's TAR (TS 102 225 v19, TS 102 226 v19). The commands of the domains
 * (PUT KEY, GET DATA, GET STATUS, SET STATUS, STORE DATA of ES6) are written once against this and called from both:
 * the format of a key and the key that deciphers it follow the transport (UICC Configuration v2.0 chapter 4, page 25:
 * "the DEK key of the current SCP session shall be used").
 */
typedef enum {
    URDOS_SD_BY_SCP03 = 1,
    URDOS_SD_BY_SCP80,
    /* A string of an Administration Session over HTTP (GP Amendment B v1.2, urdos/scp81.h). */
    URDOS_SD_BY_SCP81,
    /*
     * A CAPDU the SEMS Application forwards on the OPEN's virtual I/O (GP Amendment I v1.2 clause 4.7.1.2,
     * core/src/sems_vio.c): no channel of its own, the Security Level of the script's trust (clause 4.7.1.1).
     */
    URDOS_SD_BY_SEMS
} urdos_sd_transport;

typedef struct {
    urdos_sd_transport transport;
    uint8_t domain;      /* the domain addressed: its index in urdos/sd.h */
    bool platform;       /* the domain (and key_domain) is the ISD-A: index 0 on the platform's file system */
    uint8_t key_domain;  /* whose key set the transport's keys are (the MNO-SD's for a supplementary domain without keys) */
    uint8_t key_version; /* that key set's version: SCP03 '30' to '3F', SCP80 '01' to '0F' */
    /*
     * What protects the command: the Current Security Level of GPCS v2.4 Table 10-1 in the bits of urdos/scp03.h,
     * AUTHENTICATED and C_MAC (and C_DECRYPTION) inside an open SCP03 session (Amendment D v1.1.2 clause 5.5); for SCP80
     * AUTHENTICATED and C_MAC where the SPI asked for a cryptographic checksum and it verified, C_DECRYPTION where the
     * packet was ciphered; 0 for nothing.
     */
    uint8_t level;
    /* Key-DEK of the transport over sensitive data in place (SCP03 Amendment D v1.1.2 clause 6.2.8; SCP80 key '03' of the
     * packet's key version, TS 102 226 v19 clause 8.2.1.5); false when the data or the key is not one it can take. */
    bool (*decrypt_sensitive)(void *ctx, uint8_t key_version, uint8_t *data, size_t len);
    void *ctx;
    /* The most response data the transport can carry protected (urdos_scp03_response_room, or the response packet's room). */
    uint16_t response_room;
} urdos_sd_call;

/*
 * PUT KEY and GET DATA of a profile's security domain (core/src/sd_cmd.c), written once for both transports; and
 * what INITIALIZE UPDATE with P1 '00' would take for a domain (core/src/domain.c): the key set's owner and version
 * (false when there is none) and the Key Diversification Data, which GET DATA 'CF' returns. decrypt_sensitive's
 * `key_version` is the key set whose key '03' the command names (TS 102 226 v19 clause 8.2.1.5.0: the packet's for
 * a new key set, the changed keys' own when they are replaced); under SCP03 the session's Key-DEK deciphers
 * whatever it is (UICC Configuration v2.0 chapter 4, page 25). core/src/sd_cmd.c says which.
 */
urdos_sw urdos_sd_put_key(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_sd_get_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
bool urdos_domain_default_key_set(const urdos_card *card, uint8_t domain, bool platform, uint8_t *key_domain, uint8_t *version,
                                  uint8_t diversification[URDOS_SCP03_DIVERSIFICATION]);

/* A command of a security domain (PUT KEY, GET DATA, ...): the plain command, the plain response of at most call->response_room. */
typedef urdos_sw urdos_sd_handler(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

/*
 * The handler of a row of TS 102 226 v19 Table 8.1 (urdos/rfm.h), NULL for one the card does not have yet: the one table
 * both transports read (core/src/domain.c). urdos_cmd_domain runs card->domain_row's for the domain selected on the
 * channel, through its SCP03 session or none.
 */
urdos_sd_handler *urdos_domain_handler(int row);
/* Whether a domain takes commands: it is there and selectable (not LOCKED, not INSTALLED); `platform`: the ISD-A. */
bool urdos_domain_usable(const urdos_card *card, uint8_t domain, bool platform);
/*
 * The file system a domain is on: the ISD-A's is the platform's, which no profile holds (it is outside every
 * ISD-P); every other domain's is the enabled profile's, card->fs. NULL for the ISD-A of a card without a platform.
 */
urdos_fs *urdos_domain_fs(const urdos_card *card, bool platform);
/* The ISD-A's index on the platform's file system (urdos/sd.h layouts). */
#define URDOS_ISD_A_INDEX 0u
urdos_handler urdos_cmd_domain;
bool urdos_rsp_takes(const urdos_card *card, const urdos_command *cmd);
urdos_sw urdos_rsp_load_command(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
/* The session ended: every key wiped, an ISD-P that was being installed given up (in the transaction that is open, when one is). */
void urdos_rsp_end(urdos_card *card);
/*
 * isdr.c: the notifications of a change of the enabled profile just written in the transaction that is open, the
 * disabled one's then the enabled one's (SGP.22 v2.7 clauses 5.7.16, 5.7.17); false when they could not be kept, and the
 * transaction is then doomed: the change goes with them.
 */
bool urdos_isdr_notify_switch(urdos_card *card, uint16_t off, uint16_t on);
/*
 * isdr.c (A338): the marked change `off` to `on` carried out
 * (urdos_platform_carry_out) in the transaction that is open, with its notifications as the peer that marked it
 * asked them (the marks' v3 bit, read before the marks go); false when either fails.
 */
bool urdos_isdr_carry_out(urdos_card *card, uint16_t off, uint16_t on);
/* isdr.c: the notifications of one profile for one event, in the transaction that is open (RPM's Delete, core/src/rpm.c). */
bool urdos_isdr_notify_event(urdos_card *card, uint16_t slot, uint8_t event);
/* The owner of the runtime's own proactive commands (toolkit.c). */
#define URDOS_OWNER_RUNTIME 0x00u
/* The transaction a command runs in; for a card that has files. */
urdos_tx *urdos_card_tx(urdos_card *card);

/*
 * The FCP template of a file (clause 11.1.1.3) into out, which holds URDOS_RESPONSE_MAX bytes.
 * Returns its length, 0 when the file cannot be read.
 */
uint16_t urdos_fcp_build(const urdos_card *card, urdos_node node, uint8_t *out);

/*
 * The EF a command works on: the one its SFI names in the current directory, which then becomes
 * the current EF with the record pointer reset (clause 8.4.3), or the current EF when sfi is 0.
 */
urdos_sw urdos_target_ef(urdos_card *card, uint8_t sfi, urdos_node *ef, urdos_file_info *info);

/* The status a file's life cycle gives a command that reads or updates its content, URDOS_SW_OK when it may. */
urdos_sw urdos_lifecycle_for_read(const urdos_file_info *info);

/*
 * The access rule of a file against the PINs as they stand: URDOS_SW_OK, or '69 82' when the
 * condition for the access mode (urdos/access.h) is not met or cannot be determined.
 */
urdos_sw urdos_access_check(const urdos_card *card, urdos_node file, uint8_t mode);
/* The access condition of a file for the RFM instance whose command session runs (core/src/rfm.c): mode, or ins when 0. */
urdos_sw urdos_rfm_condition(const urdos_card *card, urdos_node file, uint8_t mode, uint8_t ins);
/* The row of Table 10.5 of a class and instruction, -1 for none (core/src/card.c). */
int urdos_find_command(urdos_cla cla, uint8_t cla_byte, uint8_t ins);
/*
 * The owed list of the secured packet being processed (core/src/ota.c, choices 209 and 213): an action its script asks
 * for, false when the list is full or the objects do not fit (the action is then not performable); and the place of the
 * Proof of Receipt, at an early response.
 */
bool urdos_ota_owe_action(urdos_card *card, uint8_t type, uint8_t qualifier, uint8_t destination, const uint8_t *objects,
                          uint16_t len);
void urdos_ota_owe_response_here(urdos_card *card);

/* The verification state of a PIN, kept for the card session. */
bool urdos_pin_is_verified(const urdos_card *card, urdos_pin pin);
void urdos_pin_set_verified(urdos_card *card, urdos_pin pin, bool verified);

/*
 * core/src/se.c: the security environment of TS 102 221 v18.4 clause 9.3 and the universal PIN. The SE of an
 * application (URDOS_NODE_NONE: none active), of the current channel; the application PIN of an ADF (0 for
 * none); the usage qualifier of the universal PIN in a directory's PS template DO (clause 9.5.2); and the
 * terminal's access condition of a file in the channel's SE (urdos_access_check without an RFM session).
 */
uint8_t urdos_se_for(const urdos_fs *fs, urdos_node adf);
uint8_t urdos_se_current(const urdos_card *card);
uint8_t urdos_se_application_pin(const urdos_fs *fs, urdos_node adf);
uint8_t urdos_se_usage_qualifier(const urdos_card *card, urdos_node directory);
urdos_sw urdos_se_access_check(const urdos_card *card, urdos_node file, uint8_t mode, uint8_t ins);

/* Response stage, clause 7.3.1.1.5. */
void urdos_pending_clear(urdos_card *card);

/*
 * The proactive session (core/src/proactive.c). urdos_proactive_issue builds a command of the
 * given type, qualifier and destination device around objects already coded as COMPREHENSION-TLV,
 * for the application `owner`; false when the slot is taken, no TERMINAL PROFILE came in this card
 * session, or the command does not fit. urdos_proactive_status is the status that goes out in place
 * of sw of the command `index` (of Table 10.5, URDOS_CMD_COUNT for an applet's) while a command waits, its F2 forms only
 * where the command's column of Table 10.16 has them (urdos_proactive_f2_form); urdos_proactive_fetched marks the command as gone out with a FETCH;
 * urdos_proactive_waited counts a command that is not its TERMINAL RESPONSE.
 */
/* What a command changed of the slot before its commit, for card.c to take back when the commit fails. */
typedef struct {
    uint8_t state;
    uint8_t len;
    uint8_t waited;
    bool outcome_due;
    urdos_proactive_outcome outcome;
    urdos_toolkit toolkit;
} urdos_proactive_mark;
void urdos_proactive_save(const urdos_card *card, urdos_proactive_mark *mark);
void urdos_proactive_restore(urdos_card *card, const urdos_proactive_mark *mark);
void urdos_proactive_clear(urdos_card *card);
bool urdos_proactive_issue(urdos_card *card, uint8_t owner, uint8_t type, uint8_t qualifier, uint8_t destination,
                           const uint8_t *objects, uint16_t objects_len);
bool urdos_proactive_f2_form(int index);
urdos_sw urdos_proactive_status(const urdos_card *card, int index, urdos_sw sw);
void urdos_proactive_fetched(urdos_card *card);
void urdos_proactive_waited(urdos_card *card);

/*
 * The toolkit runtime (core/src/toolkit.c). urdos_toolkit_profile: a TERMINAL PROFILE came.
 * urdos_toolkit_after_command: after a command whose commit held, the outcome that is due goes to its
 * owner (with the data field of the TERMINAL RESPONSE when that command was it, else NULL), then the
 * applications get their turn. urdos_toolkit_envelope: an Event download or Timer expiration, its value.
 */
void urdos_toolkit_clear(urdos_card *card);
bool urdos_terminal_offers(const urdos_card *card, uint8_t byte, uint8_t bit);
void urdos_toolkit_profile(urdos_card *card);
/* The applications that ask for events changed (one became active): the list is owed again, as after a TERMINAL PROFILE. */
void urdos_toolkit_events_changed(urdos_card *card);
void urdos_toolkit_after_command(urdos_card *card, const uint8_t *response, uint16_t len);
void urdos_toolkit_outcome(urdos_card *card, const uint8_t *response, uint16_t len);
urdos_sw urdos_toolkit_envelope(urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len);
/* The application of the build with this identifier, NULL for none (the commands of core/src/bip.c check their owner with it). */
const urdos_toolkit_application *urdos_toolkit_application_of(uint8_t id);
/*
 * The secured packets of SMS-PP data download (core/src/ota.c). urdos_ota_sms_pp: an ENVELOPE (SMS-PP DOWNLOAD), its
 * value after the tag and length. urdos_ota_issue_owed: a Proof of Receipt by SEND SHORT MESSAGE that waits, put in the
 * free slot (true when it was).
 */
urdos_sw urdos_ota_sms_pp(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp);
/* ENVELOPE (USSD DATA DOWNLOAD) 'D9', its value (TS 31.111 v19.4 clause 7.6.2); the ENVELOPE routing calls it. */
urdos_sw urdos_ota_ussd(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp);
/* ENVELOPE (CELL BROADCAST DOWNLOAD) 'D2', its value (TS 31.111 v19.4 clause 7.1.2.2); the ENVELOPE routing calls it. */
urdos_sw urdos_ota_cell_broadcast(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp);
/*
 * A235: a short message the terminal stored in EF SMS by UPDATE RECORD (TS 31.130 v19.2.0 clause 6.2,
 * EVENT_FORMATTED_SMS_PP_UPD), called after the command by core/src/toolkit.c: the absolute record number and the
 * record status, the RP-OA, the SMS TPDU, the AID of the ADF it is under (none: 0). Its Command Packet, single or
 * joined across records, is verified and deciphered for the toolkit applet of its TAR; no response of any kind. False
 * while a packet's actions or Proof of Receipt wait (the update is then left for a later turn), true otherwise.
 */
bool urdos_ota_sms_upd(urdos_card *card, uint8_t record, uint8_t status, const uint8_t *rp_oa, uint8_t rp_oa_len, const uint8_t *tpdu,
                       uint16_t tpdu_len, const uint8_t *aid, uint8_t aid_len);
/* One Command Packet of TS 102 225 v19 clause 7 from a TCP channel; the response in ota_octets.response. */
uint16_t urdos_ota_tcp(urdos_card *card, const uint8_t *data, uint16_t len, uint16_t *out_len);
void urdos_ota_clear(urdos_card *card);
bool urdos_ota_issue_owed(urdos_card *card);
/*
 * card.c around a command: urdos_ota_restore puts back card->ota as it was before a command whose commit failed and
 * drops a concatenated message's slot that the command started or replaced (its octets are no longer the ones the
 * restored state describes); urdos_ota_held, after a commit that held, wipes the octets of a slot that is empty now.
 */
void urdos_ota_restore(urdos_card *card, const urdos_ota *before);
void urdos_ota_held(urdos_card *card);
void urdos_pending_set(urdos_card *card, const uint8_t *data, uint16_t len, urdos_sw sw);
/*
 * More of the same response behind what urdos_pending_set holds: when the pending octets are all delivered, the next
 * URDOS_RESPONSE_MAX of these take their place, until none is left (SGP.22 v2.7 clause 5.7.2: a response over 256
 * octets is fetched "using several GET RESPONSE commands"). `data` has to stay where it is until then. Dropped with
 * the pending data.
 */
void urdos_pending_more(urdos_card *card, const uint8_t *data, uint16_t len);
/* The rest of a response from `from` to `total`, each piece made by `again` when GET RESPONSE asks for it (urdos_card.pending_again). */
void urdos_pending_again(urdos_card *card, bool (*again)(urdos_card *card, uint32_t from, uint8_t *out, uint16_t len), uint32_t total,
                         uint32_t from);

/* ---- the ISD-R (core/src/isdr.c) ---- */
/*
 * SELECT by AID of a security domain (GlobalPlatform Card Specification v2.4 clause 11.9, P2 '00' or '02'). *domain is
 * false when the name is no security domain's of this card: the command is then somebody else's to answer.
 */
urdos_sw urdos_isdr_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *domain);
/* The request being put together is dropped: a reset, or the channel it came on is closed. */
/*
 * Row A322: STORE DATA to the ECASD inside a session of its own key set, open on the channel (card.c routes it
 * here only then; urdos/ecasd.h). '69 82' at a level without C-MAC or with a key shorter than the sequence needs; '6A
 * 86' for a P1 that is not the DGI format or a block out of order; '6A 80' for data that does not decode or a result the
 * checks refuse; '69 85' for a result that breaks a rule of the identity; '6A 88' for a CI key to remove that the card
 * does not hold; '6A 84' when the stage or the platform has no room.
 */
urdos_sw urdos_ecasd_store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
void urdos_isdr_clear(urdos_card *card);
/* What the terminal declared in TERMINAL CAPABILITY: a mask of URDOS_DEVICE_*. */
uint8_t urdos_isdr_declared(const urdos_card *card);
/*
 * An ES10 function of the ISD-R by the number of its tag 'BF xx', NULL for one that is not built: for the IPAe, which calls
 * them in process with the request in card->isdr.request (GetEUICCInfo1 for ESipa.InitiateAuthentication).
 */
typedef urdos_sw urdos_isdr_es10(urdos_card *card, size_t request_len, struct urdos_der_out *out);
urdos_isdr_es10 *urdos_isdr_function(uint32_t tag_number);
/* Case 2 rules on the pending data for a header with P3 = Le. Writes data and status to out. */
size_t urdos_pending_deliver(urdos_card *card, uint8_t p3, uint8_t *out);

/*
 * GET STATUS and SET STATUS of a profile's security domain (core/src/sd_status.c), the command
 * plain and its response plain, written against urdos_sd_call for both transports. `call->level` is
 * the Current Security Level of GPCS v2.4 Table 10-1: both commands need AUTHENTICATED (b8) in it.
 */
urdos_sw urdos_sd_get_status(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_sd_set_status(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
/* The GET STATUS listing of one domain that goes on after '63 10', forgotten; and every domain's (a reset, a profile switch). */
void urdos_sd_status_forget(urdos_card *card, uint8_t domain, bool platform);
void urdos_sd_status_forget_all(urdos_card *card);
/* Whether an instruction 'F2' in a proprietary class is GET STATUS of the domain selected (true) or STATUS of TS 102 221 v18.4. */
bool urdos_sd_status_is_get_status(uint8_t p1);

#endif
