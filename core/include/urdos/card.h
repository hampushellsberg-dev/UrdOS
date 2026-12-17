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

/* UrdOS: the card as the terminal sees it: power, reset, ATR, one command at a time. */
#ifndef URDOS_CARD_H
#define URDOS_CARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/aka.h"
#include "urdos/ara.h"
#include "urdos/isdr.h"
#include "urdos/random.h"
#include "urdos/features.h"
#include "urdos/fs.h"
#include "urdos/tx.h"
#include "urdos/sw.h"
#include "urdos/ota.h"
#include "urdos/scp11.h"
#include "urdos/scp03.h"
#include "urdos/sems.h"
#include "urdos/sd_load.h"
#include "urdos/sd_perso.h"
#include "urdos/ssim.h"
#include "urdos/sc484.h"
#include "urdos/ecat.h"

struct urdos_profile;
struct urdos_install;

/*
 * The port's memory for a profile being installed beside the card's own (a download, core/src/rsp_session.c): its
 * profile, the table of its slice (`entries`: one for each unit of the largest room it may have), its file system, the
 * installer's state, and the capacities its file system is made with.
 */
typedef struct urdos_install_place {
    struct urdos_profile *profile;
    uint16_t *table;
    uint16_t entries;
    urdos_fs *fs;
    struct urdos_install *install;
    uint16_t nodes;
    uint16_t secrets;
    uint16_t objects;
} urdos_install_place;
#include "urdos/toolkit.h"
#include "urdos/ipae.h"
#include "urdos/applet_rt.h"
#include "urdos/bip.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"
#include "urdos/hpsim.h"

struct urdos_area;

/* The largest response data field of a short APDU (TS 102 221 v18.4 clause 10.1.6). */
#define URDOS_RESPONSE_MAX 256u
/* A short command APDU: header, Lc, 255 data bytes, Le (clause 10.1.4). */
#define URDOS_COMMAND_MAX 261u
/*
 * An APDU of extended length as the transports carry it whole (T = 1, the virtual reader, the USB link): the
 * header, a three-octet Lc with up to 32767 octets of data and a two-octet Le (Lc from 1 to 32767), and a
 * response of up to 32767 octets and the status. The card's commands and those of its applets stay short,
 * URDOS_COMMAND_MAX and URDOS_RESPONSE_MAX: TS 102 221 v18.4 clauses 10.1.4 and 10.1.6 give Lc and Le one
 * octet, the ATR declares no extended length, and the card answers '67 00' to an extended one (UX-90, A299).
 */
#define URDOS_EXT_DATA_MAX 32767u
#define URDOS_EXT_COMMAND_MAX (7u + URDOS_EXT_DATA_MAX + 2u)
#define URDOS_EXT_RESPONSE_MAX (URDOS_EXT_DATA_MAX + 2u)

/* The basic channel and 19 more: Tables 10.3 and 10.4a number them 0 to 19 (clause 8.7). */
#define URDOS_CHANNELS_MAX 20u

/* What the current tag pointer of a channel was last set by (TS 102 221 v18.4 clause 11.3.0). */
typedef enum {
    URDOS_TAG_NONE = 0,
    URDOS_TAG_RETRIEVE,
    URDOS_TAG_SET
} urdos_tag_mode;
/* The previous data oriented command of the channel ended without an error: its block may be sent again. */
#define URDOS_TAG_PREVIOUS_OK 0x01u
/* That block was a first one, so it came with the tag and the length. */
#define URDOS_TAG_PREVIOUS_HEAD 0x02u

/*
 * The current tag pointer and its context: the object of the current EF a transfer is on, and
 * where in it. Counted from the object, never from the body, which another channel's SET DATA
 * may move under it.
 */
typedef struct urdos_tag_pointer {
    uint32_t tag;          /* its octets big-endian */
    uint32_t total;        /* RETRIEVE DATA: the octets of the object's TLV; SET DATA: of its value */
    uint32_t done;         /* octets transferred */
    uint32_t previous;     /* where the previous block began, in the same count */
    uint16_t previous_len; /* and its octets */
    uint8_t mode;          /* urdos_tag_mode */
    uint8_t flags;         /* URDOS_TAG_PREVIOUS_* */
} urdos_tag_pointer;

/* What a logical channel has selected (clauses 8.4 and 8.5). */
typedef struct urdos_selection {
    urdos_node df;  /* the current directory */
    urdos_node ef;  /* the current EF, or URDOS_NODE_NONE */
    urdos_node adf; /* the ADF of the active application, or URDOS_NODE_NONE */
    uint8_t record; /* the record pointer; 0 while it is not set */
    bool application_initialized; /* told by STATUS (Table 11.8) */
    uint8_t application; /* urdos_application: a security domain selected on this channel (urdos/isdr.h) */
    uint8_t domain;      /* with URDOS_APPLICATION_SD: the profile's domain, its index in urdos/sd.h */
    /* With URDOS_APPLICATION_SD: the domain is the ISD-A, index 0 on the platform's file system (urdos/sd.h). */
    bool domain_platform;
    urdos_tag_pointer tag; /* of the current EF, when it is a BER-TLV structure EF */
} urdos_selection;

/*
 * A port's source of noise for the seed: up to `cap` bytes into `out`, how many in *got. False
 * when the source failed.
 */
typedef bool urdos_noise_source(void *context, uint8_t *out, size_t cap, size_t *got);

struct urdos_rfm_session;

/*
 * An SCP03 session of a security domain of the profile: the channel it is on, the domain, the key set it was initiated
 * with (its owner, the MNO-SD for a supplementary domain without keys, and its version: where PUT KEY finds Key-DEK
 * again), the protocol's state. A slot is used while the library holds a session in it, and freed when it ends one.
 */
#define URDOS_DOMAIN_SESSIONS 2u
typedef struct {
    bool used;
    uint8_t channel;
    uint8_t domain;
    bool platform; /* the domain and its key set are the ISD-A's (urdos_selection.domain_platform) */
    uint8_t key_domain;
    uint8_t key_version;
    /*
     * Key-DEK as INITIALIZE UPDATE found it: the session's sensitive data stays under it although a PUT KEY of the session
     * replaces or moves its own key set (UICC Configuration v2.0 chapter 4: "the DEK key of the current SCP session").
     */
    uint8_t dek_len;
    uint8_t dek[URDOS_SCP03_KEY_MAX];
    urdos_scp03 scp;
    /* A102: an SCP11c session (GP Amendment F v1.2 Annex B) and the 'BF20' of its certificate (Table B-2). */
    bool scp11c;
    /* Annex B.4: BEGIN TRANSACTION taken, COMMIT or ROLLBACK not yet (core/src/scp11c_tx.c). */
    bool transaction;
    uint8_t authorizations_len;
    uint8_t authorizations[URDOS_SCP11_AUTHORIZATIONS_MAX];
} urdos_domain_session;

/*
 * Where the GET STATUS of a domain goes on after '63 10' (core/src/sd_status.c), one per domain of the profile
 * (urdos/sd.h URDOS_SD_MAX): the context is the domain's, kept across the command sessions of the secured packets
 * as well (TS 102 226 v19 clause 8.2.1.6.0). RAM only, forgotten at a reset (urdos_sd_status_forget_all).
 */
#define URDOS_SD_STATUS_DOMAINS 16u
typedef struct {
    uint8_t p1;   /* the subset that answered '63 10'; 0 when no listing goes on */
    uint8_t next; /* the index of the domain the next occurrence starts at */
} urdos_sd_status_cursor;

typedef struct urdos_card {
    const urdos_features *features;
    urdos_fs *fs;
    /* The transaction of the storage the files are on; a command is one (urdos/tx.h). */
    urdos_tx tx;
    bool powered;

    /*
     * Logical channels (clauses 8.7 and 10.3). `sel` is the selection of channel `channel`, the
     * one the last command came on; what the other open channels have selected waits in
     * `channels`. Bit n of channels_open: channel n is open; the basic channel always is. After
     * activation only the basic channel is open and the MF is its current directory (clause 8.4.0).
     */
    urdos_selection sel;
    uint8_t channel;
    uint32_t channels_open;
    urdos_selection channels[URDOS_CHANNELS_MAX];
    /*
     * Which PINs have been verified since the card was activated: one bit per PIN of the file
     * system (clause 9.4.4: the status is the same on every logical channel).
     */
    uint8_t pin_verified[URDOS_PIN_SLOTS / 8u];
    /* What the terminal declared in this card session (clauses 11.1.19 and 11.2.1). */
    urdos_terminal terminal;
    /* The Terminal capability template as sent (urdos/toolkit.h), RAM only. */
    urdos_terminal_capability terminal_capability;
    /* The proactive command of the card session, if one is issued (TS 102 223 v18.3 clause 6.3). */
    urdos_proactive proactive;
    /* The toolkit runtime: the event list and the turns of the applications (core/src/toolkit.c). */
    urdos_toolkit toolkit;
    /*
     * The file updates and stored short messages waiting for their event (urdos/toolkit.h; toolkit.updates
     * of them count), and what the command running wrote (kind 0: nothing yet), RAM of the card session.
     */
    urdos_tk_update file_updates[URDOS_TK_UPDATES_MAX];
    urdos_tk_update file_seen;
    /*
     * Row A169: the command aborted a SET DATA transfer that was not complete (urdos_tag_pointer_end, core/src/cmd_data.c):
     * its EF and the tag, taken once the command has run whatever it answers (TS 102 241 v18.1 clause 6.2, NOTE 2 (3);
     * urdos_file_event_take_abort).
     */
    bool file_aborted;
    urdos_node file_abort_ef;
    uint32_t file_abort_tag;
    /* The IPAe's state, RAM of the card session (core/src/ipae.c; cleared with the toolkit's). */
    urdos_ipae ipae;
    /* The IPAe's count while the network is lost, RAM only and kept over a warm reset (urdos/ipae.h). */
    urdos_ipae_loss ipae_loss;
    /* The eIM's DTLS session kept for resumption, RAM only, kept over a warm reset (urdos/ipae.h). */
    urdos_ipae_resume ipae_resume;
    /* The BIP channels and the BIP agent's PUSH and CAT_TP, RAM of the card session (core/src/bip.c, cattp_link.c). */
    urdos_bip bip;
    /* The Administration Session over HTTP, RAM of the card session (core/src/scp81.c; cleared with urdos_ota). */
    urdos_scp81 scp81;
    /* USAT Application Pairing (urdos/usat_pairing.h, urdos_pairing_state): RAM of the card session, cleared at every reset. */
    uint8_t usat_pairing;
    /*
     * GP CIC v2.1 clause 5.12.2.2 (page 71): whether a SELECT [by name] [first or only occurrence] has been processed
     * since the last card reset; without one, SELECT [next occurrence] of a domain is '6A86' (core/src/cmd_select.c,
     * core/src/domain.c, core/src/isdr.c). RAM of the card session, cleared at every reset.
     */
    bool gp_first_selected;
    /*
     * A117: the Smartcard Web Server's local transport (core/src/scws_local.c). The port's memory
     * (urdos_scws_local_attach), or NULL in a build without the option scws_local; a pointer in every build.
     */
    struct urdos_scws_local *scws_local;
    /* What the secured packets of SMS-PP data download leave for after their command (core/src/ota.c). */
    urdos_ota ota;
    /* The entries of card->ota's owed list; out of the copy card.c makes of card->ota, append-only within a command. */
    urdos_ota_action owed[URDOS_OTA_OWED_MAX];
    /* The octets of the secured packets: segments, the whole packet, its secured data (core/src/ota.c). */
    urdos_ota_octets ota_octets;
    /* The command session of Remote File Management being run, while the secured packet that brought it is (urdos/rfm.h). */
    const struct urdos_rfm_session *rfm;
    /*
     * A part of the command being processed is on the storage already (a PIN attempt is counted
     * there before the value is compared). If the rest cannot be stored, the answer says that
     * the memory changed.
     */
    bool part_committed;
    /*
     * GAP5 (U-S17): the answer a handler knows for its command when the command's transaction is doomed and its writes
     * are undone (a LOAD whose static data found no room: '6A84', GPCS v2.4 Table 11-60), and the instruction it is for;
     * 0 for none. The dispatcher gives it in place of '64 00' only to that instruction, so a command that carried it
     * (an ENVELOPE, a SEMS script) keeps its own answer.
     */
    urdos_sw undone_sw;
    uint8_t undone_ins;

    /*
     * Response data kept for GET RESPONSE (clauses 7.3.1.1.5 and 12.1.1). It belongs to the
     * command just processed; any other command drops it.
     */
    uint8_t pending[URDOS_RESPONSE_MAX];
    uint16_t pending_len;
    uint16_t pending_off;
    urdos_sw pending_sw;
    /* The command of Table 10.5 it belongs to (URDOS_CMD_COUNT for an applet's), for its status's form (row A132). */
    uint8_t pending_index;
    uint8_t pending_channel; /* the channel of that command: GET RESPONSE on another one finds nothing (clause 12.1.1.1) */
    /*
     * The data waiting is a first block of RETRIEVE DATA, which over T = 0 reaches the terminal
     * only by GET RESPONSE (clause 11.3.1.1, NOTE 3): the tag pointer of that channel moves by
     * what GET RESPONSE delivers of it, so that a next block goes on where the terminal stopped.
     */
    bool pending_retrieve;
    /* The rest of a response longer than `pending`, where its owner keeps it (core/src/resp.c). */
    const uint8_t *pending_more;
    uint16_t pending_more_len;
    /*
     * Or the rest of a response too long for any memory the card has for it, made again a window at a time by its owner
     * (core/src/isdr.c): the function that writes octets [from, from + len) of it, its length, where the next window begins.
     */
    bool (*pending_again)(struct urdos_card *card, uint32_t from, uint8_t *out, uint16_t len);
    uint32_t pending_again_total;
    uint32_t pending_again_next;
    /* The response waiting carries an R-MAC over its own status: delivered with it, never as '91 XX' (core/src/domain.c). */
    bool pending_rmac;

    /* The platform this card is a profile of, or NULL for a card that is a file system alone: no ISD-R then. */
    struct urdos_platform *platform;
    /*
     * The port's memory for the profile the card has open: the profile and the table of its slice. The card's file
     * system is mounted on it, and mounted again on another slot's when the enabled profile changes.
     */
    struct urdos_profile *profile;
    uint16_t *profile_table;
    uint16_t profile_entries;
    /* The command running wrote a change of the enabled profile: carried out when its transaction holds (card.c). */
    bool switch_due;
    /*
     * The store reported an irrecoverable memory failure (urdos_store_failure) that the CAT Runtime Environment has not
     * raised yet as EVENT_MEMORY_FAILURE (core/src/toolkit.c urdos_toolkit_after_command). RAM: a start forgets it.
     */
    bool memory_due;
    /*
     * The command running was an eUICC Package of PSMOs: the deletions it marked "to be deleted" are carried out once its
     * transaction holds, in a transaction of their own (SGP.32 v1.3 clause 3.3.1 step 8b; core/src/psmo.c, card.c).
     */
    bool psmo_due;
    /*
     * The AuthenticateServer of the RSP session under way carried a matchingId in ctxParams1 (SGP.32 v1.3 clause
     * 5.9.6: immediate enabling only "in case the MatchingID is missing"; core/src/psmo.c urdos_psmo_matching_id).
     */
    bool matching_id;
    /* The options of the LPAe the device activated in this card session (urdos/lpae.h, SGP.22 v2.7 clause 5.7.1). */
    uint8_t lpae_active;
    /*
     * What MANAGE LSI (configure LSIs) agreed with Tables 6d and 6e of SGP.22 v3.1 for this card session
     * (urdos/mep.h): the MEP mode (URDOS_MEP_SEP when none was), the eSIM Ports for Enabled Profiles (0: not agreed,
     * one), and this LSE's own eSIM Port, its LSI. Set by core/src/cmd_lsi.c, read by EnableProfile (core/src/isdr.c).
     */
    uint8_t mep_mode;
    uint8_t mep_ports;
    uint8_t mep_port;
    /*
     * MEP: the LSE base this card is an LSE of (urdos_lsi_init sets it, and mep_port to the LSE's LSI), or
     * NULL for a card alone; the platform's `moves` as this card last mounted its port's file system
     * (urdos_card_mount_current); and a change of this card's port carried out by the TERMINAL RESPONSE to a REFRESH in
     * "UICC Reset" mode, which the port shows after its reset (core/src/isdr.c urdos_isdr_refresh_ended). In every build,
     * so that the card's layout is one.
     */
    struct urdos_lsi *lsi;
    uint32_t platform_moves;
    bool port_held;
    /*
     * GP Amendment F v1.2 Annex B.3, the domains (a bit each, index < URDOS_SD_MAX) whose objects pending
     * completion are deleted in a transaction of their own: after the command that closed their SCP11c
     * session, and before the first command after a reset (core/src/card.c, core/src/scp11c_tx.c).
     */
    uint32_t scp11c_sweep_due;
    /* Where a download installs, or NULL: the card then refuses ConfigureISDP for lack of memory. */
    urdos_install_place *place;
    /* With it, REFRESH goes to the terminal after the switch, which then keeps the toolkit's state for it (a memory reset that deleted the enabled profile). */
    bool refresh_due;
    urdos_isdr isdr;
    /*
     * Row A322: the ECASD's renewal sequence under way (core/src/ecasd.c): its channel and the block number the
     * next STORE DATA has to carry; a new session on the channel ends it (core/src/domain.c). Its blocks are staged on the
     * platform.
     */
    struct {
        bool collecting;
        uint8_t channel;
        uint8_t next_block;
    } ecasd;
    /* The Connection SAs of TS 102 484 v11.2 and the APDUs their TRANSACT DATA brings (urdos/sc484.h). */
    urdos_sc484 sc484;
    /*
     * And the eCAT clients of TS 102 223 v18.3 class "u", with their secure channels (urdos/ecat.h). The
     * port's memory (urdos_ecat_attach), or NULL in a build without the option ecat; a pointer in every build.
     */
    struct urdos_ecat *ecat;
    /*
     * The SCP03 sessions of the profile's security domains (core/src/domain.c): at least two at a time and one per domain
     * (UICC Configuration v2.0 clause 3.1.2), each bound to the logical channel it was initiated on. RAM only.
     */
    urdos_domain_session sessions[URDOS_DOMAIN_SESSIONS];
    /* The row of TS 102 226 v19 Table 8.1 the running command is, for a domain's command; URDOS_RAM_COUNT for none. */
    uint8_t domain_row;

    /*
     * Random numbers. The generator is instantiated at the first use in a card session, from
     * the seed on the storage and what the port's source adds, and the seed is replaced in the
     * same command: no random byte leaves the card before the seed it came from is gone from
     * the storage. A reset ends the generator with the card session.
     */
    urdos_random random;
    urdos_noise_source *noise;
    void *noise_context;
    /* The entropy source behind `noise` (urdos/entropy.h), or NULL; its start-up test runs at every power-on and reset. */
    struct urdos_entropy *entropy;
    /* The GET STATUS listings that go on, by domain. */
    urdos_sd_status_cursor sd_status[URDOS_SD_STATUS_DOMAINS];
    urdos_sd_status_cursor sd_status_isd_a; /* the ISD-A's own listing */
    /* The applet runtime (urdos/applet_rt.h), or NULL for a card that runs no applet (urdos_card_set_applet_rt). */
    urdos_applet_rt *applet_rt;
    /*
     * The life-cycle unit and the store's flash the wipe erases (urdos_card_set_lifecycle), and the card's
     * state in RAM in two words, the second the complement: only the pair ALIVE is a card that works.
     */
    const struct urdos_flash *lifecycle;
    const struct urdos_flash *wipe_store;
    uint32_t life;
    uint32_t life_inv;
    /* The load context of INSTALL [for load] and LOAD (urdos/sd_load.h), RAM, deleted at a card reset. */
    urdos_sd_load_context load;
    /*
     * What the port's contact layer offers in the ATR beside T = 0 (urdos/atr.h URDOS_ATR_T1
     * and URDOS_ATR_LSI), set by the port after urdos_card_init; 0: T = 0 alone.
     */
    uint8_t interfaces;
    /* What this card session knows of a status SUSPEND UICC stored (core/src/admin.h URDOS_SUSPENDED_*). */
    uint8_t suspended;
    /* A domain's STORE DATA sequence or PUT KEY chain (urdos/sd_perso.h), RAM, ended at a card reset. */
    urdos_sd_perso_place perso;
    /* The SSIM's EAP conversation (urdos/ssim.h), RAM, ended at a card reset. */
    urdos_ssim_session ssim;
    /* The HPSIM's registration poll (urdos/hpsim.h), RAM of the card session, cleared at a card reset. */
    urdos_hpsim_poll hpsim;
    /* The chain of the odd AUTHENTICATE (urdos/aka.h), RAM, wiped at a card reset and a change of profile. */
    urdos_auth_chain auth_chain;
    /*
     * A102: PK.OCE.ECKA from PERFORM SECURITY OPERATION, for the MUTUAL AUTHENTICATE that follows on the same
     * channel and domain (GP Amendment F v1.2 clauses 6.4.1, 6.5.1); RAM, gone at a reset, a selection, its use.
     */
    struct {
        bool set;
        uint8_t channel;
        uint8_t domain;
        bool platform;
        uint8_t reference;
        uint8_t q[65];
        uint8_t subject_len;
        uint8_t subject[16];
        /* The value of the certificate's 'BF20' (Amd F Table 6-12), 0 octets for none. */
        uint8_t authorizations_len;
        uint8_t authorizations[URDOS_SCP11_AUTHORIZATIONS_MAX];
        /* A certificate chain under way (clause 6.4.1): the key of the last CERT.KA-KLOC.ECDSA taken. */
        bool chain;
        uint8_t chain_q[65];
    } scp11_oce;
    /* The port's firmware region and the OS update application's RAM (urdos/osupdate.h), or NULL. */
    struct urdos_osu_place *osu;
    /*
     * Register page UX-57: the power bench of a build with the option bench_power (urdos/bench_power.h), set
     * by the port after urdos_card_init, or NULL. The field is in every build, so that the card's layout is one whether a
     * port's sources see the option or not; only a build with the option reads it (core/src/card.c).
     */
    struct urdos_bench *bench;
    /*
     * The hybrid SUCI scheme's memory, URDOS_SUCI_HYBRID_WORK octets the port gives (urdos/suci_hybrid.h),
     * or NULL: the scheme off (the default). Its response is fetched by GET RESPONSE from here.
     */
    uint8_t *suci_hybrid;
    /* The access rule applications' RAM (urdos/ara.h, core/src/ara.c), cleared at a reset and a change of profile. */
    urdos_ara_ram ara;
    /* The SEMS Application's script (urdos/sems.h, core/src/sems*.c): the card's, cleared at a reset, kept at a change of profile. */
    urdos_sems_ram sems;
} urdos_card;

/* fs is a mounted file system with an MF. Without one the card answers every file command '6F 00'. */
/*
 * `card` is static storage: zeros before the first call, or the card of an earlier call. There is
 * one card in a program, because the crypto library's arena is set up here and is that card's.
 */
void urdos_card_init(urdos_card *card, const urdos_features *features, urdos_fs *fs);
/*
 * MEP: a card that is a further LSE of the same program, an eSIM Port beside the first card's: the same as
 * urdos_card_init but for the crypto arena, which the first card's urdos_card_init set up and the cards share (each
 * card's generator holds its part of it while it lives, core/src/crypto_random.c).
 */
void urdos_card_init_lse(urdos_card *card, const urdos_features *features, urdos_fs *fs);
/*
 * MEP: whether this card is one eSIM Port of several (an LSE of a base with more than one LSE, urdos/lsi.h), and the card
 * of eSIM Port `port` of its base, or NULL (a card alone has its own port alone).
 */
bool urdos_card_beside(const urdos_card *card);
urdos_card *urdos_card_of_port(const urdos_card *card, uint8_t port);
/*
 * What the port can add to the seed: a source of noise, or none (NULL), which leaves the chain of
 * stored seeds alone. A source that fails stops the random numbers of the card session; the
 * card does not go on with less than the port said it has.
 */
/*
 * The platform the card is on (urdos/platform.h), mounted: with it the card is an eUICC and has an ISD-R. After
 * urdos_card_init, whose file system need not be mounted: this is where it is. Installations that did not end are
 * dropped (urdos_platform_recover), then the card's file system is mounted on the slot the registry names: the
 * enabled profile's, or with none enabled the default file system's (SGP.22 v2.7 clause 3.4.3). `profile` and `table`
 * (`entries` of them: one for each unit of the largest profile's room at least) are the port's memory for the open
 * profile and stay the card's. False: the platform has neither, and the card has no files. A NULL platform: a card
 * that is a file system alone, as urdos_card_init left it.
 */
bool urdos_card_set_platform(urdos_card *card, struct urdos_platform *platform, struct urdos_profile *profile, uint16_t *table,
                             uint16_t entries);
void urdos_card_set_noise_source(urdos_card *card, urdos_noise_source *source, void *context);
/*
 * The card's noise source as an entropy source of NIST SP 800-90B (urdos/entropy.h, initialised by the port): its
 * health tests on the raw samples, the conditioned output in the seed material. Its start-up test runs at every
 * power-on and reset, with the generator's known answer (urdos_random_self_test). NULL: none, as with no noise source.
 */
struct urdos_entropy;
void urdos_card_set_entropy(urdos_card *card, struct urdos_entropy *entropy);
/*
 * The applet runtime (or NULL), after urdos_card_set_platform: the port's (urdos_applet_rt_port),
 * its areas opened as the card's (urdos/applet_rt.h urdos_applet_rt_attach).
 */
void urdos_card_set_applet_rt(urdos_card *card, urdos_applet_rt *rt);
/*
 * The life-cycle unit (urdos/lifecycle.h) and the flash of the store it wipes. A port reads the unit
 * before it mounts the store: on a TERMINATED unit it mounts nothing and calls this right after
 * urdos_card_init (true: the wipe is carried on here, and the card answers the ATR and '6E 00' to
 * every command from now on); on an OPERATIONAL one it calls this after urdos_card_set_platform.
 * NULL: a card that cannot terminate (its faults are counted all the same).
 */
bool urdos_card_set_lifecycle(urdos_card *card, const struct urdos_flash *lifecycle, const struct urdos_flash *store);
/* Whether the card is TERMINATED (any pair of its state words but ALIVE). */
bool urdos_card_terminated(const urdos_card *card);
/*
 * The place's areas opened again as at a change of the enabled profile (the ISD-A's kept, the enabled
 * profile's closed and opened), so that an area a LOAD has just made is held. Nothing is written.
 */
void urdos_card_applet_areas(urdos_card *card);

/* Activation and cold reset: every volatile state is cleared. */
void urdos_card_power_on(urdos_card *card);
/* Deactivation. The card answers nothing until it is activated again. */
void urdos_card_power_off(urdos_card *card);
/* Warm reset (clause 6.5.2): the same clean state as after activation. */
void urdos_card_reset(urdos_card *card);

size_t urdos_card_atr(const urdos_card *card, uint8_t *out, size_t cap);

/*
 * One command APDU in, one response APDU out, with T=0 behaviour at APDU level:
 * '61 xx' and GET RESPONSE, '6C xx' (clause 7.3.1.1).
 * out_cap has to hold URDOS_RESPONSE_MAX + 2. Returns the response length, 0 when not powered.
 */
size_t urdos_card_apdu(urdos_card *card, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap);
/*
 * For a T=0 port (TS 102 221 v18.4 clause 7.2.2.0: "The direction of the transmission is assumed to be known to both the
 * UICC and the terminal"): whether P3 of this five-byte header is Le (data goes out, or none moves) rather than Lc (data
 * comes in), by the same choice of command row urdos_card_apdu makes, the selected security domain's included. Changes
 * nothing. A header the card would refuse (its class, its channel, an instruction it does not have) is answered Le: its
 * status word then goes out at once, before any data.
 */
bool urdos_card_p3_is_le(const urdos_card *card, const uint8_t header[5]);

#endif
