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

/* UrdOS: power, reset and the command layer. TS 102 221 v18.4 clauses 7.3.1.1, 8.4.0, 10.1. */
#include <string.h>

#include "urdos/ecasd.h"
#include "urdos/elf_upgrade.h"
#include "admin.h"
#include "internal.h"
#include "ara_card.h"
#include "sems_card.h"
#include "lwm2m.h"
#include "osupdate_card.h"
#include "psmo.h"
#include "urdos/lpae.h"
#include "sd_chain.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "sd_scp11.h"
#include "casd.h"
#include "urdos/aka.h"
#include "urdos/applet_rt.h"
#include "urdos/atr.h"
#include "urdos/cla.h"
#include "urdos/entropy.h"
#include "urdos/lifecycle.h"
#include "urdos/lsi.h"
#include "urdos/mep.h"
#include "urdos/mask.h"
#include "urdos/platform.h"
#include "urdos/random.h"
#include "urdos/rfm.h"
#include "urdos/sd_isdr.h"
#include "urdos/store.h"
#include "urdos/scws.h"
#include "urdos/wipe.h"
#include "urdos/sd_install.h"

/*
 * The areas the applet runtime runs applets from, opened again as at a change of the
 * enabled profile (urdos/applet_rt.h urdos_applet_rt_areas). Nothing is written.
 */
void urdos_card_applet_areas(urdos_card *card)
{
    urdos_applet_rt_areas(card);
}

bool urdos_card_has_files(const urdos_card *card)
{
    return card->fs != NULL && urdos_fs_mf(card->fs) != URDOS_NODE_NONE;
}

/*
 * The transaction a command runs in: the one of whoever owns the storage the card's files are on, and where the
 * files are all a storage holds, the card's own for it (made at the first command after the card was given its files,
 * and again when they are mounted elsewhere).
 */
urdos_tx *urdos_card_tx(urdos_card *card)
{
    return urdos_tx_of(&card->tx, card->fs);
}

static void start_platform(urdos_card *card);
static bool same_slot_open(const urdos_card *card, bool *same_slot);

/* The card's state words: ALIVE and its complement, anything else TERMINATED. */
#define LIFE_ALIVE 0x6A95C35Au
#define LIFE_DEAD 0x956A3CA5u

bool urdos_card_terminated(const urdos_card *card)
{
    const volatile uint32_t *life = &card->life;
    const volatile uint32_t *life_inv = &card->life_inv;

    return !(*life == LIFE_ALIVE && *life_inv == ~LIFE_ALIVE && (*life ^ *life_inv) == 0xFFFFFFFFu);
}

static void set_dead(urdos_card *card)
{
    volatile uint32_t *life = &card->life;
    volatile uint32_t *life_inv = &card->life_inv;

    *life = LIFE_DEAD;
    *life_inv = ~LIFE_DEAD;
}

/*
 * The wipe of a TERMINATED card (urdos/lifecycle.h): the store's flash erased but for the life-cycle
 * unit, carried on at every start until its record is there; and every secret the card holds in RAM
 * overwritten: the generator, the sessions, the crypto library's arena, the applet runtime and its latch,
 * the platform, profile and file system the card was told, the RAM of its optional applications, and the
 * card itself but for what answers the ATR and '6E 00'. What the port keeps beside them (the store's page
 * map, its buffers of a transaction, wiped at their end) is the port's. Called again at every command.
 */
static void wipe_card(urdos_card *card)
{
    const urdos_features *features = card->features;
    const urdos_flash *lifecycle = card->lifecycle;
    const urdos_flash *store = card->wipe_store;
    bool powered = card->powered;

    if (lifecycle != NULL && store != NULL) {
        (void)urdos_lc_wipe(lifecycle, store);
    }
    if (card->fs == NULL && card->platform == NULL && card->applet_rt == NULL && card->profile == NULL) {
        return; /* the RAM was wiped already */
    }
    urdos_random_clear(&card->random);
    urdos_ipae_clear(card, false);
    memset(&card->ipae_loss, 0, sizeof(card->ipae_loss));
    urdos_wipe(&card->ipae_resume, sizeof(card->ipae_resume));
    urdos_domain_session_end_all(card);
    urdos_rsp_end(card);
    urdos_crypto_arena_wipe();
    /* The runtime's state wiped, its fault latch to the state that reads as locked: no applet of this card runs again. */
    urdos_applet_rt_wipe(card);
    if (card->platform != NULL) {
        urdos_wipe(card->platform, sizeof(*card->platform));
    }
    if (card->profile != NULL) {
        urdos_wipe(card->profile, sizeof(*card->profile));
    }
    if (card->fs != NULL) {
        urdos_wipe(card->fs, sizeof(*card->fs));
    }
    /* And the RAM the port gave the build's optional applications (TLS state, keys, PIN entries). */
    if (card->scws_local != NULL) {
        urdos_wipe(card->scws_local, sizeof(*card->scws_local));
    }
    if (card->ota_octets.ui != NULL) {
        urdos_wipe(card->ota_octets.ui, sizeof(*card->ota_octets.ui));
    }
    if (card->ecat != NULL) {
        urdos_wipe(card->ecat, sizeof(*card->ecat));
    }
    urdos_wipe(card, sizeof(*card));
    card->features = features;
    card->lifecycle = lifecycle;
    card->wipe_store = store;
    card->powered = powered;
    set_dead(card);
}

/* TERMINATED: the marker made durable first, the card's state in RAM after it, the wipe last. */
static void terminate(urdos_card *card)
{
    if (card->lifecycle == NULL) {
        return; /* a card made without a life-cycle unit counts its faults and cannot terminate */
    }
    (void)urdos_lc_terminate(card->lifecycle);
    set_dead(card);
}

/*
 * The latch's response, at the detection itself (the count first): the command's transaction aborted and the
 * count written in one of its own (urdos_applet_rt_fault_record), then, at the image's limit, TERMINATED. The
 * count the store then holds decides; one that does not read terminates nothing (the latch holds anyway).
 */
static void card_fault(void *ctx, uint8_t source)
{
    urdos_card *card = ctx;
    uint16_t count = 0u;
    uint16_t limit;

    if (card->platform == NULL) {
        return;
    }
    /*
     * The transaction the applet runtime writes in (urdos/applet_rt.h), the platform's: with no file system
     * mounted the card's own is none of the store's, and an applet's command runs in the platform's.
     */
    (void)urdos_applet_rt_fault_record(card->platform, &card->platform->tx, source);
    if (!urdos_applet_rt_fault_count(card->platform, &count, NULL)) {
        return;
    }
    limit = urdos_applet_rt_fault_limit(card->platform);
    if (limit != URDOS_FAULT_LIMIT_NEVER && count >= limit) {
        terminate(card);
    }
}

/*
 * Design row C25: a page of the store whose checksum holds and whose tag does not (urdos_store_alarm), found at the
 * mount or by a read since, is a detection as the latch's are: the runtime's
 * latch locked and the fault counted through it, or counted alone on a card without the runtime. Asked after the
 * start and after each command, when no operation of the store is under way, before anything is answered.
 */
/* A failure the store could not absorb waits for the runtime's next turn (TS 102 241 v18.1 clause 6.2). */
static void memory_watch(urdos_card *card)
{
    const urdos_storage *storage = (card->platform != NULL) ? card->platform->storage : (card->fs != NULL) ? card->fs->storage : NULL;

    if (urdos_store_failure(urdos_store_of(storage))) {
        card->memory_due = true;
    }
}

static void store_alarm(urdos_card *card)
{
    const urdos_storage *storage = (card->platform != NULL) ? card->platform->storage : (card->fs != NULL) ? card->fs->storage : NULL;

    memory_watch(card);
    if (!urdos_store_alarm(urdos_store_of(storage))) {
        return;
    }
    if (!urdos_applet_rt_fault(card, URDOS_FAULT_STORE_TAG)) {
        card_fault(card, URDOS_FAULT_STORE_TAG);
    }
}

/* A count at the limit already (a cut between its commit and the marker): the marker now, at the start. */
static void terminate_if_due(urdos_card *card)
{
    uint16_t count = 0u;
    uint16_t limit;

    if (card->platform == NULL || card->lifecycle == NULL || !urdos_applet_rt_fault_count(card->platform, &count, NULL)) {
        return;
    }
    limit = urdos_applet_rt_fault_limit(card->platform);
    if (limit != URDOS_FAULT_LIMIT_NEVER && count >= limit) {
        terminate(card);
    }
}

bool urdos_card_set_lifecycle(urdos_card *card, const struct urdos_flash *lifecycle, const struct urdos_flash *store)
{
    card->lifecycle = lifecycle;
    card->wipe_store = store;
    if (lifecycle != NULL && urdos_lc_terminated(lifecycle)) {
        set_dead(card);
    }
    terminate_if_due(card);
    if (urdos_card_terminated(card)) {
        wipe_card(card);
        return true;
    }
    return false;
}

static void clear_volatile(urdos_card *card)
{
    /* Clause 8.4.0: after activation and the ATR the MF is the current directory. */
    card->sel.df = urdos_card_has_files(card) ? urdos_fs_mf(card->fs) : URDOS_NODE_NONE;
    card->sel.ef = URDOS_NODE_NONE;
    /* Clause 8.5.3: a reset of the UICC ends every application session. */
    card->sel.adf = URDOS_NODE_NONE;
    card->sel.record = 0u;
    card->sel.application_initialized = false;
    urdos_tag_pointer_clear(&card->sel);
    urdos_channels_reset(card);
    /* GPCS v2.4 clause 10.2.3: a reset or power off ends every Secure Channel Session, and the domains' listings with them. */
    urdos_domain_session_end_all(card);
    /* GP Amendment F v1.2 Annex B.3, "The card receives a card reset ... or power on" (before the next command). */
    card->scp11c_sweep_due = ~(uint32_t)0u;
    urdos_sd_status_forget_all(card);
    /* Clause 6.5: a reset starts a new card session, and no PIN has been presented in it. */
    memset(card->pin_verified, 0, sizeof(card->pin_verified));
    /* Clause 11.1.19.2.1: the terminal declares itself anew "during a new card session". */
    memset(&card->terminal, 0, sizeof(card->terminal));
    /* TS 102 223 v18.3 clause 6.5.1: a new card session knows no command of the one before. */
    urdos_proactive_clear(card);
    urdos_toolkit_clear(card);
    urdos_bip_clear(card);
    urdos_ota_clear(card);
    urdos_pending_clear(card);
    /* A request half put together belongs to the card session that sent its blocks; so does an RSP session (SGP.22 v2.7 clause 5.7.7). */
    urdos_isdr_clear(card);
    urdos_rsp_end(card);
    /* TS 102 226 v19 clause 8.2.1.0: a context saved beyond a command session "shall be deleted upon card reset". */
    urdos_sd_load_clear(card);
    /* A STORE DATA sequence or PUT KEY chain ends with the card session (GPCS v2.4 clause 11.11.1). */
    urdos_sd_perso_clear(card);
    /* The SSIM's EAP conversation is one card session's (urdos/ssim.h). */
    urdos_ssim_end(&card->ssim);
    /* The HPSIM's registration is one card session's (TS 31.104 v19.0.0 clause 8.3, urdos/hpsim.h). */
    memset(&card->hpsim, 0, sizeof(card->hpsim));
    /* An odd AUTHENTICATE's chain belongs to the card session that sent its blocks. */
    urdos_auth_chain_clear(&card->auth_chain);
    /* So does the USAT Application Pairing's result (TS 31.102 v19.5 clause 5.4.13: a pairing per card session). */
    card->usat_pairing = 0u;
    /* GP CIC v2.1 clause 5.12.2.2 (page 71): no SELECT [first or only occurrence] since this reset yet. */
    card->gp_first_selected = false;
    card->sel.application = URDOS_APPLICATION_NONE;
    card->sel.domain_platform = false;
    /* The generator of random numbers lives for one card session; the next starts from the seed this one left. */
    urdos_random_clear(&card->random);
    /* A suspended status is looked for again at the first command after the activation (core/src/cmd_suspend.c). */
    card->suspended = URDOS_SUSPENDED_UNKNOWN;
    /* TS 102 484 v11.2 clause 5.1.3.3: Connection SAs end when "UICC Power is removed" or "The UICC is reset". */
    urdos_sc484_clear(card);
    /* TS 102 223 v18.3 clause 7.5.20.1: the end of a card session ends every encapsulated command session. */
    urdos_ecat_clear(card);
    /* The access rule applications' retrievals, sessions and the ACEs' configurations (GPD_SPE_013 Table 5-14, "since the last ... power up"). */
    urdos_ara_clear(card);
    /* The SEMS Application's script and its session (GP Amendment I v1.2 clause 4.6.2.1). */
    urdos_sems_clear(card);
}

static void card_init(urdos_card *card, const urdos_features *features, urdos_fs *fs, bool arena)
{
    /*
     * `card` holds zeros or a card that was initialised before, never the leftovers of a stack:
     * a generator that such a card left alive is ended here, before its state is overwritten.
     * Then the crypto library's arena starts empty with the card.
     */
    urdos_random_clear(&card->random);
    /* So is a TLS session of the IPAe, which holds memory of the arena that is about to start empty. */
    urdos_ipae_clear(card, false);
    memset(card, 0, sizeof(*card));
    if (arena) {
        urdos_crypto_arena_init();
    }
    card->features = features;
    card->fs = fs;
    card->life = LIFE_ALIVE;
    card->life_inv = ~LIFE_ALIVE;
    clear_volatile(card);
}

void urdos_card_init(urdos_card *card, const urdos_features *features, urdos_fs *fs)
{
    card_init(card, features, fs, true);
}

void urdos_card_init_lse(urdos_card *card, const urdos_features *features, urdos_fs *fs)
{
    card_init(card, features, fs, false);
}

bool urdos_card_beside(const urdos_card *card)
{
    return card->lsi != NULL && card->lsi->count > 1u;
}

urdos_card *urdos_card_of_port(const urdos_card *card, uint8_t port)
{
    if (card->lsi == NULL || port >= card->lsi->count) {
        return NULL;
    }
    return card->lsi->lse[port];
}

/*
 * MEP: the slot opened on the card's profile; a default file system another eSIM Port has open already is seen through a
 * view (urdos_platform_default_view, SGP.22 v3.1 clause 3.4.1: every port without an Enabled Profile shows it).
 */
static bool open_slot(urdos_card *card, uint16_t slot)
{
    urdos_platform_error error;
    uint8_t port;

    /*
     * MEP: a profile that another eSIM Port's card still has open, though the registry no longer shows it on that port (a
     * DisableProfile sent from this port while CAT was not initialised there, SGP.22 v3.1 clause 2.12, and now enabled
     * here), is closed on that card first: the platform opens a slot once. That card carries the change out at its next
     * command (card_look, its count of the platform's changes being behind); a hold for its "UICC Reset" ends with it,
     * since what it held is this port's now.
     */
    for (port = 0u; urdos_card_beside(card) && port < URDOS_MEP_ENABLED_MAX; port++) {
        urdos_card *there = urdos_card_of_port(card, port);
        uint16_t shown = URDOS_SLOT_NONE;
        bool enabled = false;

        if (there == NULL || there == card || there->platform != card->platform || there->profile == NULL || !there->profile->open ||
            there->profile->view || there->profile->slot != slot ||
            (urdos_platform_current_on(card->platform, port, &shown, &enabled) && shown == slot)) {
            continue;
        }
        urdos_platform_profile_close(there->profile);
        there->port_held = false;
    }
    error = urdos_platform_profile_open(card->platform, slot, card->profile, card->profile_table, card->profile_entries);

    if (error == URDOS_PLATFORM_ERR_STATE && urdos_card_beside(card)) {
        error = urdos_platform_default_view(card->platform, slot, card->profile, card->profile_table, card->profile_entries);
    }
    return error == URDOS_PLATFORM_OK;
}

/*
 * The card's file system mounted on the slot the registry names. Nothing is written. A platform that names none, or
 * a slot that does not open, leaves a card without files.
 */
bool urdos_card_mount_current(urdos_card *card)
{
    uint16_t slot = 0u;
    bool enabled = false;

    urdos_platform_profile_close(card->profile);
    /* MEP: what the port shows now is what this card saw last (card_look, before each command). */
    card->platform_moves = card->platform->moves;
    if (urdos_platform_current_on(card->platform, card->mep_port, &slot, &enabled) && open_slot(card, slot) &&
        urdos_fs_mount(card->fs, &card->profile->slice.storage) == URDOS_FS_OK && urdos_fs_mf(card->fs) != URDOS_NODE_NONE) {
        urdos_platform_profile_bind(card->profile, card->fs);
        urdos_card_applet_areas(card);
        return true;
    }
    urdos_platform_profile_close(card->profile);
    /* Mounted on nothing: it has no MF, and every file command answers as on a card without files. */
    (void)urdos_fs_mount(card->fs, NULL);
    urdos_card_applet_areas(card);
    return false;
}

/*
 * The enabled profile changed in the command just committed, without the refresh flag (SGP.22 v2.7 clauses 5.7.16
 * and 5.7.17): "reset the PIN status", the target's file system the card's, "implicitly select the MF on the basic
 * logical channel", and "close all logical channels which still have an application of the currently enabled Profile
 * selected". It is not a new card session (clause 3.2.1 has no reset there): what the terminal declared with TERMINAL
 * CAPABILITY stays, and so do the response that waits for GET RESPONSE and the random generator. The terminal sends
 * TERMINAL PROFILE again (clause 3.2.1 step 11), and the card starts no proactive session before it (clause 5.7.16:
 * "only after a new TERMINAL PROFILE command is executed"), so the old profile's toolkit and its secured packets go.
 * Every channel that stays open is in the new file system at its MF; a security domain selected on a channel other
 * than the basic one is the eUICC's, not the profile's, and stays selected there.
 */
void urdos_card_after_switch(urdos_card *card)
{
    urdos_node mf;
    uint8_t ch;

    card->switch_due = false;
    /* Every channel with a domain of the old profile is closed or at the new MF: the domain's session is over. */
    urdos_domain_session_end_all(card);
    /* So is a personalization session of the old profile's MNO-SD, and any GET STATUS listing. */
    urdos_sd_personalisation_end(card);
    urdos_sd_perso_clear(card);
    urdos_sd_status_forget_all(card);
    /* A load into the old profile's package area ends with its domains. */
    if (card->load.owner != URDOS_AREA_ISDA) {
        urdos_sd_load_clear(card);
    } else {
        /*
         * A load into the ISD-A's package area goes on in the context it shares with a personalization session, which
         * is always of the old profile's domains (INSTALL [for personalization] is refused to the ISD-A,
         * core/src/sd_install.c install_whole): it ends with them, its Target Application an applet of the old profile.
         */
        urdos_sd_personalization_end(card);
    }
    /* So does an odd AUTHENTICATE's chain with the old profile's application. */
    urdos_auth_chain_clear(&card->auth_chain);
    /* And what the old profile's access rule applications had going (SGP.22 v3.1 Annex C.5: the rules are the profile's). */
    urdos_ara_clear(card);
    /* The live selection is the current channel's; the table holds it only once the channel changes (cmd_channel.c). */
    card->channels[card->channel] = card->sel;
    (void)urdos_card_mount_current(card);
    mf = urdos_card_has_files(card) ? urdos_fs_mf(card->fs) : URDOS_NODE_NONE;
    for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
        urdos_selection *s = &card->channels[ch];
        uint8_t application = s->application;
        bool domain = ch != 0u && (application == URDOS_APPLICATION_ISD_R || application == URDOS_APPLICATION_ECASD);

        if ((card->channels_open & (1u << ch)) == 0u) {
            continue;
        }
        /* An ADF or a security domain of the profile: "an application of the currently enabled Profile". */
        if (ch != 0u && !domain && (s->adf != URDOS_NODE_NONE || application == URDOS_APPLICATION_SD)) {
            card->channels_open &= ~(1u << ch);
        }
        memset(s, 0, sizeof(*s));
        s->df = mf;
        s->ef = URDOS_NODE_NONE;
        s->adf = URDOS_NODE_NONE;
        urdos_tag_pointer_clear(s);
        s->application = domain ? application : URDOS_APPLICATION_NONE;
        /* The ISD-R kept on its channel keeps its record (core/src/isdr.c urdos_isdr_select). */
        if (domain && application == URDOS_APPLICATION_ISD_R && card->platform != NULL && urdos_sd_isdr_find(&card->platform->fs, &s->domain)) {
            s->domain_platform = true;
        }
        /* Row A322: and the ECASD its record (urdos/ecasd.h). */
        if (domain && application == URDOS_APPLICATION_ECASD && card->platform != NULL && urdos_ecasd_find(&card->platform->fs, &s->domain)) {
            s->domain_platform = true;
        }
    }
    card->sel = card->channels[card->channel];
    memset(card->pin_verified, 0, sizeof(card->pin_verified));
    /*
     * A memory reset that deleted the enabled profile sends REFRESH (SGP.22 v2.7 clause 5.7.19): the terminal's profile
     * and the proactive slot stay for it, and its outcome resets the rest (urdos_isdr_refresh_ended).
     */
    if (card->refresh_due) {
        card->refresh_due = false;
        if (urdos_isdr_issue_refresh(card)) {
            return;
        }
    }
    card->terminal.profile_received = false;
    card->terminal.profile_len = 0u;
    urdos_proactive_clear(card);
    urdos_toolkit_clear(card);
    urdos_bip_clear(card);
    urdos_ota_clear(card);
}

bool urdos_card_set_platform(urdos_card *card, struct urdos_platform *platform, struct urdos_profile *profile, uint16_t *table,
                             uint16_t entries)
{
    if (urdos_card_terminated(card)) {
        return false;
    }
    card->platform = platform;
    card->profile = profile;
    card->profile_table = table;
    card->profile_entries = entries;
    if (platform == NULL) {
        return urdos_card_has_files(card);
    }
    start_platform(card);
    clear_volatile(card);
    return urdos_card_has_files(card);
}

/* The runtime's place given (urdos/applet_rt.h urdos_applet_rt_attach: its latch, its areas, its objects of the card). */
void urdos_card_set_applet_rt(urdos_card *card, urdos_applet_rt *rt)
{
    urdos_applet_rt_detach(card);
    card->applet_rt = rt;
    if (rt == NULL) {
        return;
    }
    urdos_applet_rt_attach(card, card_fault);
}

void urdos_card_set_noise_source(urdos_card *card, urdos_noise_source *source, void *context)
{
    card->noise = source;
    card->noise_context = context;
    card->entropy = NULL;
}

void urdos_card_set_entropy(urdos_card *card, struct urdos_entropy *entropy)
{
    urdos_card_set_noise_source(card, (entropy != NULL) ? urdos_entropy_noise : NULL, entropy);
    card->entropy = entropy;
}

/*
 * Before the first use of the card session's random numbers, at once (NIST SP 800-90B clause 4.2, a reset as the
 * on-demand test) and whether or not a draw follows: the generator's known answer (SP 800-90A r1 clause 11.3.1,
 * "prior to the first use of that DRBG (e.g., during the power-on self-testing sequence)") and the entropy
 * source's start-up test. What either finds stays latched for the card session: urdos_card_random answers 6F00.
 */
static void start_random(urdos_card *card)
{
    (void)urdos_random_self_test();
    if (card->entropy != NULL) {
        (void)urdos_entropy_start(card->entropy);
    }
}

urdos_sw urdos_card_random(urdos_card *card, uint8_t *out, size_t len)
{
    if (!card->random.seeded) {
        uint8_t material[URDOS_RANDOM_SEED_LEN + URDOS_RANDOM_NOISE_MAX];
        uint8_t next[URDOS_RANDOM_SEED_LEN];
        urdos_object seed = (card->platform == NULL && urdos_card_has_files(card)) ? urdos_fs_object_find(card->fs, URDOS_OBJECT_SEED, urdos_fs_mf(card->fs))
                                                                                   : URDOS_OBJECT_NONE;
        size_t noise = 0u;
        urdos_sw sw = URDOS_SW_OK;

        /*
         * NIST SP 800-90A r1 clause 10.1.2.3 with the stored seed as entropy input and the
         * port's noise after it. The seed for the next card session is the generator's first
         * output and goes to the storage in this command's transaction, so that it is there
         * before the command's answer is. No approved randomness source stands behind this
         * (clause 8.6.5): the card claims none. The seed is the card's: on a platform it is the platform's, whichever
         * profile is enabled; a card that is a file system alone keeps it under its MF.
         */
        if ((card->platform != NULL) ? !urdos_platform_seed_get(card->platform, material)
                                     : (seed == URDOS_OBJECT_NONE || !urdos_fs_object_read(card->fs, seed, material, URDOS_RANDOM_SEED_LEN))) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        } else if (card->noise != NULL &&
                   (!card->noise(card->noise_context, &material[URDOS_RANDOM_SEED_LEN], URDOS_RANDOM_NOISE_MAX, &noise) || noise > URDOS_RANDOM_NOISE_MAX)) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        } else if (!urdos_random_seed(&card->random, material, URDOS_RANDOM_SEED_LEN + noise) ||
                   !urdos_random_bytes(&card->random, next, sizeof(next))) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        } else if ((card->platform != NULL) ? urdos_platform_seed_put(card->platform, next) != URDOS_PLATFORM_OK
                                            : !urdos_fs_object_write(card->fs, seed, 0u, next, sizeof(next))) {
            sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        urdos_wipe(material, sizeof(material));
        urdos_wipe(next, sizeof(next));
        if (sw != URDOS_SW_OK) {
            urdos_random_clear(&card->random);
            return sw;
        }
    }
    return urdos_random_bytes(&card->random, out, len) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/*
 * A transaction of the card's own, outside a command's frame: the start's work, a REFRESH's outcome. What a command's
 * failed commit undoes (card.c's frame below) is undone here too where it matters: a random generator instantiated in
 * it rests on a seed still on the storage, so it goes.
 */
bool urdos_card_own_begin(urdos_card *card, bool *seeded)
{
    *seeded = card->random.seeded;
    return urdos_tx_begin(&card->platform->tx);
}

bool urdos_card_own_commit(urdos_card *card, bool seeded, bool ok)
{
    if (ok && urdos_tx_commit(&card->platform->tx)) {
        return true;
    }
    if (!ok) {
        urdos_tx_abort(&card->platform->tx);
    }
    if (!seeded) {
        urdos_random_clear(&card->random);
    }
    return false;
}

/*
 * A start of the card on its platform, by power or warm, before the ATR's first command: a profile whose installation did
 * not end is dropped; a memory reset begun and not ended is carried on ("the eUICC SHALL continue the
 * processing of that command upon the next eUICC power on", SGP.22 v2.7 clause 5.7.19); a change marked with the refresh
 * flag is made ("or upon reset of the eUICC", clauses 5.7.16, 5.7.17); then the card's file system is the slot the
 * registry names. Each in a transaction of its own. A memory reset or a change whose work fails is given up in a
 * transaction after it, so that no start fails on it for ever; after a power cut the storage takes no write until the
 * next start, so that cannot happen then, and the work is tried again at the next start whole.
 */
/* MEP: whether the change marked is for this card's eSIM Port. */
static bool marked_here(const urdos_card *card)
{
    uint8_t port = 0u;

    return urdos_platform_marked_port(card->platform, &port) && port == card->mep_port;
}

static void start_platform(urdos_card *card)
{
    uint16_t dropped = 0u;
    uint16_t off;
    uint16_t on;
    bool seeded;

    if (card->platform == NULL) {
        return;
    }
    if (urdos_card_own_begin(card, &seeded)) {
        (void)urdos_card_own_commit(card, seeded, urdos_platform_recover(card->platform, &dropped) == URDOS_PLATFORM_OK);
    }
    urdos_platform_profile_close(card->profile);
    if (urdos_isdr_reset_pending(card) && urdos_card_own_begin(card, &seeded) &&
        !urdos_card_own_commit(card, seeded, urdos_isdr_reset_continue(card)) &&
        urdos_card_own_begin(card, &seeded)) {
        (void)urdos_card_own_commit(card, seeded, urdos_platform_put(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, NULL, 0u) == URDOS_PLATFORM_OK);
    }
    /* MEP: a port's start carries out the change marked for it ("upon reset of either the eUICC or the Target Port", SGP.22 v3.1 clause 5.7.16). */
    card->port_held = false;
    if (urdos_platform_marked(card->platform, &off, &on) && (!urdos_card_beside(card) || marked_here(card)) && urdos_card_own_begin(card, &seeded) &&
        !urdos_card_own_commit(card, seeded, urdos_isdr_carry_out(card, off, on)) &&
        urdos_card_own_begin(card, &seeded)) {
        (void)urdos_card_own_commit(card, seeded, urdos_platform_unmark(card->platform) == URDOS_PLATFORM_OK);
    }
    /*
     * After the registry's marks: a new card session has no session context of ImmediateEnable, and a package's
     * deletions cut in their middle are made whole (SGP.32 v1.3 clauses 5.9.15, 3.3.1 step 8b; core/src/psmo.c).
     */
    urdos_psmo_start(card);
    /* An LPAe option is activated for one card session (SGP.22 v2.7 clause 5.7.1; core/src/lpae.c). */
    urdos_lpae_start(card);
    (void)urdos_card_mount_current(card);
    /*
     * A card whose description declares another current than the build's (the Pico 2 on the
     * terminal's supply, ports/pico2/board.h PICO2_SUPPLY_MA) makes the EF UMPC of the file system
     * it starts on say it (TS 102 221 v18.4 clause 13.6, Table 13.8): the image tool and the
     * installations write the build's figure. Once: the file holds the figure afterwards and no
     * later start writes. The workstation's card declares the build's figure and never writes here.
     */
    if (card->fs != NULL && card->features->max_power_ma != urdos_build_features.max_power_ma &&
        !urdos_umpc_declares(card->fs, card->features) && urdos_card_own_begin(card, &seeded)) {
        (void)urdos_card_own_commit(card, seeded, urdos_umpc_settle(card->fs, card->features));
    }
}

void urdos_card_after_refresh(urdos_card *card)
{
    urdos_terminal held = card->terminal;

    (void)urdos_card_mount_current(card);
    clear_volatile(card);
    /* "The UICC may continue using the values of terminal power supply indicated by the terminal in the UICC activation procedure preceding the REFRESH command." */
    card->terminal.has_power_supply = held.has_power_supply;
    card->terminal.supply_class = held.supply_class;
    card->terminal.supply_ma = held.supply_ma;
    card->terminal.clock = held.clock;
}

/* A card reset of the applet runtime (urdos/applet_rt.h urdos_applet_rt_reset): its latch opened again first. */
static void runtime_reset(urdos_card *card)
{
    urdos_applet_rt_reset(card, card_fault);
}

void urdos_card_power_on(urdos_card *card)
{
    /* The count of a lost network does not outlive the power (urdos/ipae.h). */
    memset(&card->ipae_loss, 0, sizeof(card->ipae_loss));
    /* Nor the eIM's DTLS session kept for resumption (urdos/ipae.h); it holds a master secret. */
    urdos_wipe(&card->ipae_resume, sizeof(card->ipae_resume));
    terminate_if_due(card);
    card->memory_due = false;
    if (urdos_card_terminated(card)) {
        wipe_card(card);
        card->powered = true;
        return;
    }
    runtime_reset(card);
    start_platform(card);
    store_alarm(card);
    clear_volatile(card);
    start_random(card);
    /* GP Amendment H v1.1 page 14 and option b8 (page 26), core/src/elf_upgrade.c. */
    urdos_elf_power_up(card);
    card->powered = true;
}

void urdos_card_power_off(urdos_card *card)
{
    /* The count of a lost network does not outlive the power (urdos/ipae.h). */
    memset(&card->ipae_loss, 0, sizeof(card->ipae_loss));
    /* Nor the eIM's DTLS session kept for resumption (urdos/ipae.h); it holds a master secret. */
    urdos_wipe(&card->ipae_resume, sizeof(card->ipae_resume));
    if (urdos_card_terminated(card)) {
        wipe_card(card);
        card->powered = false;
        return;
    }
    runtime_reset(card);
    clear_volatile(card);
    card->powered = false;
}

void urdos_card_reset(urdos_card *card)
{
    terminate_if_due(card);
    card->memory_due = false;
    if (urdos_card_terminated(card)) {
        wipe_card(card);
        return;
    }
    runtime_reset(card);
    start_platform(card);
    store_alarm(card);
    clear_volatile(card);
    start_random(card);
    /* GP Amendment H v1.1 page 14 and option b8 (page 26), core/src/elf_upgrade.c. */
    urdos_elf_power_up(card);
}

size_t urdos_card_atr(const urdos_card *card, uint8_t *out, size_t cap)
{
    /*
     * TB3 b2, "eUICC-related functions supported" (TS 102 221 v18.4 Table 6.7, page 36),
     * is the card's and not the build's alone: a card is an eUICC only when it is told
     * its platform, and a plain image has no ISD-R, so its ATR does not say it has.
     */
    urdos_features features = *card->features;
    uint8_t interfaces;

    /* A TERMINATED card has no eUICC functions, from its termination on and at every start after it. */
    features.euicc_functions = features.euicc_functions && card->platform != NULL && !urdos_card_terminated(card);
    /* TS 102 484 v11.2 clause 9.1: "A UICC shall indicate that it requires a Platform to Platform APDU secure channel in the ATR". */
    features.secure_channel_required = features.secure_channel && urdos_sc484_platform_required(card);
    /* Row A143: the MF in the termination state, TERMINATE CARD USAGE's, is in the historical bytes (TS 102 222 v17.1 clause 6.9.1). */
    interfaces = (uint8_t)(card->interfaces & (uint8_t)~URDOS_ATR_TERMINATED);
    if (urdos_card_usage_terminated(card)) {
        interfaces = (uint8_t)(interfaces | URDOS_ATR_TERMINATED);
    }
    return urdos_atr_build_offer(&features, interfaces, out, cap);
}

static size_t answer(uint8_t *out, urdos_sw sw)
{
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)(sw & 0xFFu);
    return 2u;
}

/* Clause 7.3.1.1.0: '62 xx', '63 xx' and '9x xx' may come with data; errors never do. */
static bool sw_allows_data(urdos_sw sw)
{
    uint8_t sw1 = (uint8_t)(sw >> 8);

    return sw1 == 0x62u || sw1 == 0x63u || (sw1 & 0xF0u) == 0x90u;
}

int urdos_find_command(urdos_cla cla, uint8_t cla_byte, uint8_t ins)
{
    int i;

    for (i = 0; i < (int)URDOS_CMD_COUNT; i++) {
        const urdos_ins_row *row = &urdos_ins_rows[i];

        if (row->ins != ins) {
            continue;
        }
        switch ((urdos_ins_class)row->ins_class) {
        case URDOS_INS_CLASS_INTERINDUSTRY:
            if (cla.group == URDOS_CLA_GROUP_INTERINDUSTRY) {
                return i;
            }
            break;
        case URDOS_INS_CLASS_PROPRIETARY:
            if (cla.group == URDOS_CLA_GROUP_PROPRIETARY) {
                return i;
            }
            break;
        case URDOS_INS_CLASS_80:
            if (cla_byte == 0x80u) {
                return i;
            }
            break;
        default:
            break;
        }
    }
    return -1;
}

static bool runtime_command(const uint8_t *apdu, urdos_cla cla);

/*
 * One command as the card processes it. `scp` is the open SCP03 session the command came through (urdos_card_apdu), or
 * NULL: its response is protected (Amendment D v1.1.2 clauses 6.2.5 and 6.2.7) before it becomes '61 XX'. `wrapped`:
 * the level in force has C-MAC, so the command carried its MAC as data on the wire.
 */
/*
 * The commands of TS 102 222 v17.1 whose status tables (6, 9, 19, 11, 13, 15) have '65
 * 81' and no '64 00': CREATE, DELETE and RESIZE FILE, and the three TERMINATE commands.
 */
static bool ts_102_222(int index)
{
    return index == (int)URDOS_CMD_CREATE_FILE || index == (int)URDOS_CMD_DELETE_FILE || index == (int)URDOS_CMD_RESIZE_FILE ||
           index == (int)URDOS_CMD_TERMINATE_DF || index == (int)URDOS_CMD_TERMINATE_EF || index == (int)URDOS_CMD_TERMINATE_CARD_USAGE;
}

/*
 * Rows C8 and D5: MANAGE SECURE CHANNEL and TRANSACT DATA are the card's only
 * in a build whose features claim the secure channel, which its ATR then says (TB3 b4, core/src/atr.c). TS 102 484 v11.2
 * clause 5.1.1: support "shall be indicated in the ATR as defined in ETSI TS 102 221"; TS 102 221 v18.4 clause 8.9:
 * "Support of secure channels is optional for the Terminal and the UICC" and "The support by the UICC is indicated in the
 * ATR". Without the claim both are instructions the card does not have, '6D 00' before any length or policy is looked at.
 */
static bool secure_channel_unclaimed(const urdos_card *card, int index)
{
    return (index == (int)URDOS_CMD_MANAGE_SECURE_CHANNEL || index == (int)URDOS_CMD_TRANSACT_DATA) && !card->features->secure_channel;
}

/*
 * The row of TS 102 226 v19 Table 8.1 a domain's command is over SCP03. A102: GET DATA 'BF21' carries
 * its 'A6' (GP Amendment F v1.2 Table 6-3), a case 4 command as Table 8.1's 'FF1F' and 'FF20' are.
 */
static urdos_ram_command sd_row_of(uint8_t ins, uint8_t p1, uint8_t p2)
{
    /*
     * GET DATA '0083' carries its 'A6' too (Table 6-5); 'BF30' its '5C' (GP Amendment
     * A v1.2 clause 3.3.4). The rule is urdos_ram_command_of's, for scripts too.
     */
    return urdos_ram_command_of(ins, p1, p2);
}

/*
 * The objects pending completion of the domains card->scp11c_sweep_due names deleted (GP Amendment F v1.2
 * Annex B.3), in a transaction of their own; a sweep that does not hold is tried again at the next command.
 */
static void scp11c_sweep(urdos_card *card)
{
    uint32_t due = card->scp11c_sweep_due;

    if (due != 0u && urdos_card_has_files(card) && urdos_tx_begin(urdos_card_tx(card))) {
        urdos_scp11c_pending_sweep(card, due);
        card->scp11c_sweep_due = urdos_tx_commit(urdos_card_tx(card)) ? 0u : due;
    }
}

/*
 * A424: with masking on, every command arms a source of masks from the card's random numbers for
 * its whole frame, so that a long-term key that runs in it (urdos/mask.h urdos_mask_aes_*, Milenage
 * and Tuak) runs masked under masks of this command. A draw that fails is kept: the command is then
 * undone as one whose transaction did not hold, never answered as if a MAC had been wrong.
 */
typedef struct {
    urdos_card *card;
    urdos_sw sw;
} command_masks;

static bool command_random(void *context, uint8_t *out, size_t len)
{
    command_masks *masks = context;
    urdos_sw sw = urdos_card_random(masks->card, out, len);

    if (sw != URDOS_SW_OK && masks->sw == URDOS_SW_OK) {
        masks->sw = sw;
    }
    return sw == URDOS_SW_OK;
}

/*
 * A424: after the command's commit its outcome goes to its owner and the toolkit applications get their turn (a
 * Proof of Receipt wrapped under the KIc and KID, an applet's packet), outside the command's transaction. Their
 * masks come from the generator too; its first draw of a card session replaces the stored seed, so that draw
 * goes in a transaction of its own when none is open, as the IPAe's draws do (core/src/ipae.c ipae_random). A
 * draw that fails fails the key's user, which then acts as for any failure of its own: nothing runs unmasked.
 */
static bool after_random(void *context, uint8_t *out, size_t len)
{
    command_masks *masks = context;
    urdos_card *card = masks->card;
    urdos_tx *tx = (card->platform != NULL) ? &card->platform->tx : urdos_card_tx(card);
    urdos_sw sw;

    /* As ipae_random: a card on a platform keeps its seed there, so its transaction is the platform's, files or none. */
    if (card->random.seeded || tx->open || (card->platform == NULL && !urdos_card_has_files(card))) {
        sw = urdos_card_random(card, out, len);
    } else if (!urdos_tx_begin(tx)) {
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    } else {
        sw = urdos_card_random(card, out, len);
        if (sw != URDOS_SW_OK) {
            urdos_tx_abort(tx);
        } else if (!urdos_tx_commit(tx)) {
            sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        /* A generator instantiated on a seed that is still on the storage goes (urdos_card_own_commit). */
        if (sw != URDOS_SW_OK) {
            urdos_random_clear(&card->random);
        }
    }
    if (sw != URDOS_SW_OK) {
        urdos_wipe(out, len);
        if (masks->sw == URDOS_SW_OK) {
            masks->sw = sw;
        }
        return false;
    }
    return true;
}

/*
 * Whether the basic channel's implicitly selected applet, due since the reset, is selected before the command
 * on the card's current channel is routed (dispatch) and judged so over T=0 (urdos_card_p3_is_le). GPCS v2.4
 * clause 6.4.2.1.1: once the card session is established "and before the first command is issued to the
 * card", the implicitly selectable application "shall become the selected Application on the Basic Logical
 * Channel". The selection runs in the first command's transaction, which needs one: the files',
 * else the platform's. Not while the runtime's latch is locked, when the before-command call selects nothing.
 */
static bool default_first(const urdos_card *card)
{
    /* The runtime reads its instance records for the answer, which refreshes its AID cache: no state of the card changes. */
    return (urdos_card_has_files(card) || card->platform != NULL) && !urdos_applet_rt_locked(card->applet_rt) &&
           urdos_applet_rt_default_pending((urdos_card *)(uintptr_t)card);
}

/*
 * A command refused before its body (its instruction, its channel's security policy, its length) after the
 * implicitly selected applet was selected in its transaction (`early`, dispatch): what the selection wrote is
 * committed with the refusal, which goes out unchanged. When the commit does not hold, the selection did not happen,
 * as for a command whose transaction does not hold (dispatch's undo; a selection reaches no PIN and no secured
 * packet), and the answer is that command's: '64 00', '65 81' for TS 102 222's commands and after a part committed
 * ('65 00' for ENVELOPE). Without `early` there is no selection to commit and the refusal goes out by itself.
 */
static size_t refused(urdos_card *card, bool early, bool platform_tx, const urdos_selection *sel_before, const urdos_proactive_mark *proactive_before,
                      const bool *seeded_before, int index, urdos_sw sw, uint8_t *out)
{
    urdos_pending_clear(card);
    if (early && !urdos_tx_commit(platform_tx ? &card->platform->tx : urdos_card_tx(card))) {
        uint8_t suspended_now = card->toolkit.suspended;

        card->sel = *sel_before;
        urdos_proactive_restore(card, proactive_before);
        urdos_toolkit_undo_suspension(card, suspended_now);
        if (!*seeded_before) {
            urdos_random_clear(&card->random);
        }
        sw = ts_102_222(index)        ? URDOS_SW_EXEC_MEMORY_PROBLEM
             : !card->part_committed ? URDOS_SW_EXEC_MEMORY_UNCHANGED
             : (index == (int)URDOS_CMD_ENVELOPE) ? URDOS_SW_EXEC_MEMORY_CHANGED
                                                  : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return answer(out, sw);
}

static size_t dispatch(urdos_card *card, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap, urdos_scp03 *scp, bool wrapped)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_cla cla;
    urdos_sw sw;
    int index;
    const urdos_cmd_impl *impl;
    urdos_cmd_impl domain_impl;
    bool to_applet;
    urdos_selection sel_before;
    urdos_proactive_mark proactive_before;
    urdos_ota ota_before;
    bool seeded_before;
    bool began;
    bool isd_a_only = false;
    bool early = false;
    bool rmac = false;
    bool rmac_session = false;
    bool scp11_authenticate = false;
    bool ecasd_store = false;
    uint8_t pins_before[sizeof(card->pin_verified)];
    command_masks masks;
    urdos_mask_saved masks_saved;
    bool masks_armed = false;

    if (!card->powered || out_cap < URDOS_RESPONSE_MAX + 2u) {
        return 0u;
    }
    masks.card = card;
    masks.sw = URDOS_SW_OK;
    masks_saved.source = NULL;
    masks_saved.context = NULL;
    /* No frame of an earlier command holds the runtime's view of a file now (urdos/applet_rt.h). */
    urdos_applet_rt_command_begins(card);

    /* Table 10.2: the four cases of a short command APDU. Anything else has a wrong length. */
    memset(&cmd, 0, sizeof(cmd));
    if (apdu_len < 4u) {
        urdos_pending_clear(card);
        return answer(out, URDOS_SW_WRONG_LENGTH);
    }
    cmd.cla = apdu[0];
    cmd.ins = apdu[1];
    cmd.p1 = apdu[2];
    cmd.p2 = apdu[3];
    if (apdu_len >= 5u) {
        cmd.has_p3 = true;
        cmd.p3 = apdu[4];
    }

    /* The class byte first: Tables 10.3 and 10.4a. */
    cla = urdos_cla_decode(cmd.cla);
    if (cla.group == URDOS_CLA_GROUP_NONE || cla.group == URDOS_CLA_GROUP_AX) {
        /* 'AX' is defined in Table 10.3 and carries no command in Table 10.5: this card has none for it. */
        urdos_pending_clear(card);
        return answer(out, URDOS_SW_CLA_NOT_SUPPORTED);
    }
    if (cla.secure_messaging) {
        urdos_pending_clear(card);
        return answer(out, URDOS_SW_SM_NOT_SUPPORTED);
    }
    /* A channel the card does not have, or one that is not open (clause 8.7): Table 10.12, "logical channel not supported". */
    if (!urdos_channel_is_open(card, cla.channel)) {
        urdos_pending_clear(card);
        return answer(out, URDOS_SW_CHANNEL_NOT_SUPPORTED);
    }
    /*
     * Clause 12.1.1.1: GET RESPONSE comes "on the same logical channel before sending a command
     * APDU in another logical channel. Otherwise, the response is lost."
     */
    if (cla.channel != card->pending_channel) {
        urdos_pending_clear(card);
    }
    urdos_channel_enter(card, cla.channel);

    /*
     * The basic channel's implicitly selected applet, due since the reset, is selected before this command is
     * routed or refused (default_first), in this command's transaction, begun here as below it would be: the
     * files', else the platform's. What a command's undo puts back is taken first, and the resumption of an ELF
     * upgrade runs before the selection, as below. The command then goes where every later one goes: to the applet
     * when it takes it (an implicit selection takes a proprietary class the card has no command for), to the card
     * otherwise, '6D 00' only when neither has it. A card with no such applet due routes the command as below.
     */
    if (default_first(card)) {
        scp11c_sweep(card);
        isd_a_only = !urdos_card_has_files(card);
        early = urdos_tx_begin(isd_a_only ? &card->platform->tx : urdos_card_tx(card));
    }
    if (early) {
        sel_before = card->sel;
        urdos_proactive_save(card, &proactive_before);
        ota_before = card->ota;
        memcpy(pins_before, card->pin_verified, sizeof(pins_before));
        seeded_before = card->random.seeded;
        card->part_committed = false;
        card->undone_sw = 0u;
        if (urdos_elf_resumption_due()) {
            urdos_elf_before_command(card, cmd.ins);
        }
        urdos_applet_rt_before_command(card);
    }

    /*
     * Then the pair of class and instruction: Table 10.5. With a domain of the profile selected, a command of the
     * GlobalPlatform class that the domain has is the domain's (TS 102 221 v18.4 Table 10.5 note 2: GET STATUS against
     * STATUS, STORE DATA against the ISD-R's; core/src/domain.c), and goes the way of any other below.
     * GET DATA 'CA' with an ISO class too, as at the ISD-R and the ECASD below
     * (GPCS v2.4 clause 11.3.2, Table 11-27: CLA "'00' - '0F', '40' - '4F', '60' - '6F'"; TS 102 226 v19 clause 8.2.1.7.0:
     * "The value '00' for the CLA byte is optional"), answered with the object's value alone (urdos_sd_get_data's `iso`,
     * CIC v2.1 clause 5.5.2.4). Not 'CB': CIC v2.1 clause 5.5.2.1, "If the instruction byte is 'CB', a response of '6D00'
     * shall be returned"; and no other instruction of the domain with an ISO class.
     */
    card->domain_row = (uint8_t)URDOS_RAM_COUNT;
    if (card->sel.application == URDOS_APPLICATION_SD && !cla.secure_messaging &&
        (cla.group == URDOS_CLA_GROUP_PROPRIETARY || (cla.group == URDOS_CLA_GROUP_INTERINDUSTRY && cmd.ins == URDOS_ISDR_INS_GET_DATA))) {
        urdos_ram_command row = sd_row_of(cmd.ins, cmd.p1, cmd.p2);

        /* 'F2' is STATUS for P1 '00' to '02' (TS 102 221 v18.4 Table 11.8) and GET STATUS for any other. */
        if (row != URDOS_RAM_COUNT && urdos_domain_handler((int)row) != NULL &&
            (row != URDOS_RAM_GET_STATUS || urdos_sd_status_is_get_status(cmd.p1))) {
            card->domain_row = (uint8_t)row;
        }
        /* MANAGE ELF UPGRADE (GP Amendment H v1.1 clause 4.1), a domain's command with no row of Table 8.1. */
        if (row == URDOS_RAM_COUNT && cmd.ins == URDOS_ELF_INS && urdos_elf_upgrade_on()) {
            card->domain_row = URDOS_DOMAIN_ROW_ELF_UPGRADE;
        }
        /* SCP03D-02: BEGIN and END R-MAC SESSION (Amendment D v1.1.2 clauses 7.1.3, 7.1.4) of the domain. */
        rmac_session = card->domain_row == (uint8_t)URDOS_RAM_COUNT &&
                       (cmd.ins == URDOS_SCP03_INS_BEGIN_RMAC_SESSION || cmd.ins == URDOS_SCP03_INS_END_RMAC_SESSION);
        /* A102: INTERNAL AUTHENTICATE of SCP11b (GP Amendment F v1.2 clause 6.6) of the domain. */
        scp11_authenticate = card->domain_row == (uint8_t)URDOS_RAM_COUNT &&
                             (cmd.ins == URDOS_SCP11_INS_INTERNAL_AUTHENTICATE || cmd.ins == URDOS_SCP11_INS_PERFORM_SECURITY_OPERATION ||
                              /* '12' is FETCH (TS 102 221) but in a session that protected it (Amd F Table B-4). */
                              (cmd.ins == URDOS_SCP11_INS_PERFORM_TRANSACTION && wrapped) ||
                              (cmd.ins == URDOS_SCP11_INS_MUTUAL_AUTHENTICATE && cmd.p2 != 0x00u) ||
                              /* GP6: INITIALIZE SECURITY of GP Amendment A v1.2 clause 6.1 (scenario #4). */
                              cmd.ins == URDOS_CASD_INS_INITIALIZE_SECURITY);
    }
    /*
     * The ISD-R with its key sets (urdos/sd_isdr.h) takes the rows of the ISD-A's administration (core/src/domain.c
     * ISD_A_ROWS) only inside a secure channel of its own that is open on the channel, the command having come
     * through it (`scp`, authenticated: GPCS Amendment D v1.1.2 clause 5.6); outside one every command is what it
     * was, STORE DATA ES10's (SGP.22 v2.7 clause 5.7.2: the ES10 functions take no secure channel).
     */
    if (scp != NULL && scp->state == URDOS_SCP03_OPEN && urdos_sd_isdr_selected(&card->sel) && cla.group == URDOS_CLA_GROUP_PROPRIETARY &&
        !cla.secure_messaging) {
        urdos_ram_command row = sd_row_of(cmd.ins, cmd.p1, cmd.p2);

        if (row != URDOS_RAM_COUNT && urdos_domain_handler((int)row) != NULL &&
            (row != URDOS_RAM_GET_STATUS || urdos_sd_status_is_get_status(cmd.p1))) {
            card->domain_row = (uint8_t)row;
        }
    }
    /*
     * The reference-card comparison (row 6): the ISD-R is a security domain (SGP.22 v2.7 Annex A), and GET DATA
     * "can be issued even if no Secure Channel Session was previously established" (CIC v2.1 clause 5.5.2; GPCS
     * v2.4 clause 11.3.2.1 names the tags every security domain supports). The ISD-R with its record takes it
     * outside a session as the ISD-A does, from the same handler; the keyless one is urdos_isdr_get_data's, below.
     * Row A2: with an ISO class too. GPCS v2.4 clause 11.3.2, Table 11-27: CLA "'00' -
     * '0F', '40' - '4F', '60' - '6F'" beside '8X', 'CX' and 'EX' for INS 'CA'; the answer is then the object's
     * value alone (clause 11.3.3.1, CIC v2.1 clause 5.5.2.4), urdos_sd_get_data's `iso`. 'CB' is not taken: CIC
     * v2.1 clause 5.5.2.1, "If the instruction byte is 'CB', a response of '6D00' shall be returned". A class with
     * secure messaging never gets here ('68 82' above). A3: and the ECASD with its EUM key set (SGP.22 v2.7 clause
     * 2.4.2: a GlobalPlatform security domain), in its session or outside one, from its record (urdos/ecasd.h).
     */
    if (card->domain_row == (uint8_t)URDOS_RAM_COUNT && (urdos_sd_isdr_selected(&card->sel) || urdos_ecasd_selected(&card->sel)) &&
        (cla.group == URDOS_CLA_GROUP_PROPRIETARY || cla.group == URDOS_CLA_GROUP_INTERINDUSTRY) && !cla.secure_messaging &&
        cmd.ins == URDOS_ISDR_INS_GET_DATA) {
        urdos_ram_command row = sd_row_of(cmd.ins, cmd.p1, cmd.p2);

        if (row == URDOS_RAM_GET_DATA_CASE_2 || row == URDOS_RAM_GET_DATA_CASE_4) {
            card->domain_row = (uint8_t)row;
        }
    }
    /*
     * Row A322: the ECASD with its EUM key set takes STORE DATA, the renewal of urdos/ecasd.h, only inside a
     * secure channel of its own open on the channel, the command having come through it; outside one every command is
     * what it was (the ECASD answers SELECT and GET DATA as before).
     */
    ecasd_store = scp != NULL && scp->state == URDOS_SCP03_OPEN && urdos_ecasd_selected(&card->sel) && cla.group == URDOS_CLA_GROUP_PROPRIETARY &&
                  !cla.secure_messaging && cmd.ins == URDOS_ECASD_INS_STORE_DATA;
    /*
     * With an applet selected on the channel every command but the card's own (runtime_command) is the applet's (GPCS
     * v2.4 clauses 6.4.2.3, 6.4.3.3), its case read from its length (urdos_applet_rt_process; no column of Table 10.16).
     */
    to_applet = urdos_applet_rt_routes(card, apdu, apdu_len, runtime_command(apdu, cla));
    /*
     * GPCS v2.4 clause 11.1.5.1, "All the commands of the sequence shall directly
     * follow each other": a command to an applet is no command of a domain's sequence.
     */
    /* A PROCESS SCRIPT COMMAND leaves the SEMS Target's sequence to the commands it forwards. */
    if (!urdos_sems_keeps_sequence(card, cmd.cla, cmd.ins)) {
        urdos_sd_perso_apdu(card, card->channel, cmd.ins, to_applet ? (int)URDOS_RAM_COUNT : (int)card->domain_row);
    }
    if (to_applet) {
        domain_impl.handler = urdos_applet_rt_process;
        domain_impl.p3_use = (uint8_t)URDOS_P3_IS_LE_OR_ABSENT;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (scp11_authenticate) {
        domain_impl.handler = (cmd.ins == URDOS_SCP11_INS_INTERNAL_AUTHENTICATE)         ? urdos_cmd_internal_authenticate
                              : (cmd.ins == URDOS_SCP11_INS_PERFORM_SECURITY_OPERATION) ? urdos_cmd_perform_security_operation
                              : (cmd.ins == URDOS_SCP11_INS_PERFORM_TRANSACTION)        ? urdos_cmd_perform_transaction
                              : (cmd.ins == URDOS_CASD_INS_INITIALIZE_SECURITY)         ? urdos_cmd_initialize_security
                                                                                        : urdos_cmd_mutual_authenticate;
        /* PERFORM TRANSACTION OPERATION has no Lc, no data and no Le (GP Amendment F v1.2 Table B-4). */
        domain_impl.p3_use = (uint8_t)((cmd.ins == URDOS_SCP11_INS_PERFORM_TRANSACTION) ? URDOS_P3_IS_LE_OR_ABSENT : URDOS_P3_IS_LC);
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (ecasd_store) {
        domain_impl.handler = urdos_ecasd_store_data;
        /* GPCS v2.4 Table 11-88: Lc, data, and Le when a response comes (KEY_GENERATE's). */
        domain_impl.p3_use = (uint8_t)URDOS_P3_IS_LC;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (rmac_session) {
        domain_impl.handler = urdos_cmd_rmac_session;
        domain_impl.p3_use = (uint8_t)URDOS_P3_IS_LC;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (card->domain_row != (uint8_t)URDOS_RAM_COUNT) {
        domain_impl.handler = urdos_cmd_domain;
        /* MANAGE ELF UPGRADE is case 3 or 4 (Amd H Table 4-1, "Lc", "Data"): its row beyond Table 8.1's is no Le's. */
        domain_impl.p3_use = urdos_ram_p3_is_le((urdos_ram_command)card->domain_row) ? (uint8_t)URDOS_P3_IS_LE : (uint8_t)URDOS_P3_IS_LC;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if ((cla.group == URDOS_CLA_GROUP_PROPRIETARY || cla.group == URDOS_CLA_GROUP_INTERINDUSTRY) && cmd.ins == URDOS_ISDR_INS_GET_DATA &&
               !card->sel.domain_platform && (card->sel.application == URDOS_APPLICATION_ISD_R || card->sel.application == URDOS_APPLICATION_ECASD)) {
        /*
         * The keyless ISD-R and the ECASD without its EUM key set: GET DATA of a domain that holds no object (core/src/isdr.c),
         * with an ISO class as with the GlobalPlatform one (GPCS v2.4 Table 11-27). its
         * P3 from the row of the tag as for a domain with a record (urdos_ram_command_of): '2F00' "a tag list shall be present
         * and coded as '5C 00'" (GPCS v2.4 clause 11.3.2.2), a case 4 command whose P3 is Lc.
         */
        domain_impl.handler = urdos_isdr_get_data;
        domain_impl.p3_use = urdos_ram_p3_is_le(sd_row_of(cmd.ins, cmd.p1, cmd.p2)) ? (uint8_t)URDOS_P3_IS_LE : (uint8_t)URDOS_P3_IS_LC;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (cla.group == URDOS_CLA_GROUP_PROPRIETARY && urdos_osu_routes(&card->sel) && !runtime_command(apdu, cla)) {
        /* The OS update application's own commands, no row of Table 10.5 (core/src/osupdate_load.c). */
        domain_impl.handler = urdos_osu_command;
        domain_impl.p3_use = urdos_osu_p3_is_le(cmd.ins) ? (uint8_t)URDOS_P3_IS_LE : (uint8_t)URDOS_P3_IS_LC;
        index = (int)URDOS_CMD_COUNT;
        impl = &domain_impl;
    } else if (urdos_ara_route(card, &cmd, runtime_command(apdu, cla), &index, &domain_impl)) {
        /* GET DATA and the class's other commands of a selected access rule application (core/src/ara.c). */
        impl = &domain_impl;
    } else if (urdos_sems_route(card, &cmd, runtime_command(apdu, cla), &index, &domain_impl)) {
        /* GET DATA, PROCESS SCRIPT COMMAND and STORE DATA of the selected SEMS Application (core/src/sems.c). */
        impl = &domain_impl;
    } else if (urdos_lwm2m_route(card, &cmd, &index, &domain_impl)) {
        /* GET DATA, STORE DATA and INITIALIZE UPDATE of an LwM2M application (core/src/lwm2m.c). */
        impl = &domain_impl;
    } else {
        index = urdos_find_command(cla, cmd.cla, cmd.ins);
        if (index < 0 || urdos_cmd_impls[index].handler == NULL || secure_channel_unclaimed(card, index)) {
            return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, URDOS_SW_INS_NOT_SUPPORTED, out);
        }
        impl = &urdos_cmd_impls[index];
    }
    /* The security policy of the secure channels (TS 102 484 v11.2 clauses 5.3, 9.1 and 9.2; core/src/sc484.c). */
    sw = urdos_sc484_check(card, index, cla.channel, cmd.p1);
    if (sw != URDOS_SW_OK) {
        return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, sw, out);
    }
    /* The LwM2M Bootstrap application's files only inside its SCP03 session at '33' (core/src/lwm2m_boot.c). */
    sw = urdos_lwm2m_gate(card, index, &cmd, scp);
    if (sw != URDOS_SW_OK) {
        return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, sw, out);
    }

    /*
     * The body. For a command whose fifth byte is Le there is no command data. One that came through an SCP03 session
     * carried its C-MAC as data on the wire, a case 4 command whose Le never reaches the card over T=0 (clause
     * 7.3.1.1.4): unwrapped, its header alone is as good as one with Le, and its response goes out as a case 4 one.
     */
    if (to_applet ? apdu_len <= 5u : urdos_p3_is_le_header(impl->p3_use, cmd.p1, cmd.p2)) {
        if (apdu_len != 5u && (!urdos_p3_may_be_absent(impl->p3_use) || apdu_len != 4u) && (!wrapped || apdu_len != 4u)) {
            return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, URDOS_SW_WRONG_LENGTH, out);
        }
    } else if (apdu_len > 5u) {
        size_t lc = cmd.p3;

        if (lc == 0u) {
            /* Lc is 1 to 255 (clause 10.1.4); '00' followed by more bytes would be an extended length. */
            return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, URDOS_SW_WRONG_LENGTH, out);
        }
        /*
         * Case 3, or case 4 with its Le byte. Over T=0 the Le of a case 4 command never
         * reaches the card (clause 7.3.1.1.4), so it changes nothing here.
         */
        if (apdu_len != 5u + lc && apdu_len != 6u + lc) {
            return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, URDOS_SW_WRONG_LENGTH, out);
        }
        cmd.data = &apdu[5];
        cmd.data_len = (uint16_t)lc;
    } else if (cmd.has_p3 && cmd.p3 != 0u) {
        /* A header that announces Lc data bytes and brings none. */
        return refused(card, early, isd_a_only, &sel_before, &proactive_before, &seeded_before, index, URDOS_SW_WRONG_LENGTH, out);
    }

    /* Clause 12.1.1.1: pending response data belongs to the previous command only. */
    if (index != (int)URDOS_CMD_GET_RESPONSE) {
        urdos_pending_clear(card);
    }

    resp.buf = out;
    resp.len = 0u;
    /*
     * A command is one transaction of the storage: what it wrote is there
     * after a power cut whole or not at all. It is committed whatever the
     * status word: a PIN that was presented wrongly has to keep its count.
     */
    /*
     * With no profile enabled the card has no files and no command transaction; a command to the ISD-A still
     * writes (PUT KEY, the seed of its card challenge), on the platform's file system: it runs in the platform's.
     */
    /*
     * What an SCP11c session left "pending completion" when the card was reset, or when its session was
     * closed outside a command's transaction, is deleted before this command, in a transaction of its own.
     */
    scp11c_sweep(card);
    isd_a_only = !urdos_card_has_files(card) && card->platform != NULL && card->sel.application == URDOS_APPLICATION_SD &&
                 card->sel.domain_platform;
    /*
     * So does the ISD-R's secure channel and the administration it opens, on the
     * platform's file system; its ES10 functions keep their own transactions.
     */
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL && urdos_sd_isdr_selected(&card->sel) &&
                                (card->domain_row != (uint8_t)URDOS_RAM_COUNT || index == (int)URDOS_CMD_INITIALIZE_UPDATE));
    /* So do the SEMS Application's commands, its records on the platform's file system (core/src/sems.c). */
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL && urdos_sems_selected(&card->sel));
    /* Row A322: so does the ECASD's renewal, on the platform's file system. */
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL && urdos_ecasd_selected(&card->sel) &&
                                (ecasd_store || index == (int)URDOS_CMD_INITIALIZE_UPDATE));
    /*
     * So does every command that reaches an applet, its heap on the platform (the applet runtime writes in this
     * transaction): one to the channel's applet (its command, GET RESPONSE, a SELECT or MANAGE CHANNEL that deselects
     * it), a SELECT by DF name, which may select one and is then dispatched to it (GPCS v2.4 clause 6.4.2.1.2), and
     * MANAGE CHANNEL CLOSE, which ends the session of the applet of the channel it closes (GPCS v2.4 clauses 6.4.2.2
     * and 6.4.3.2). The runtime's before-command call runs in it, and so does the first command on the basic channel
     * after a reset when that call selects the implicitly selected applet (GPCS v2.4 clause 6.4.2.1.1).
     */
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL &&
                                (card->sel.application == URDOS_APPLICATION_APPLET || card->sel.application == URDOS_APPLICATION_APPLET_IMPLICIT));
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL && urdos_applet_rt_runs(card->applet_rt) &&
                                ((index == (int)URDOS_CMD_SELECT && cmd.p1 == 0x04u) || (index == (int)URDOS_CMD_MANAGE_CHANNEL && cmd.p1 == 0x80u)));
    isd_a_only = isd_a_only || (!urdos_card_has_files(card) && card->platform != NULL && urdos_applet_rt_default_pending(card));
    /* The transaction the default selection began above is this command's, the platform's with no file system. */
    isd_a_only = isd_a_only || (early && !urdos_card_has_files(card));
    if (!early && ((urdos_card_has_files(card) && !urdos_tx_begin(urdos_card_tx(card))) || (isd_a_only && !urdos_tx_begin(&card->platform->tx)))) {
        /* The same for a transaction that does not begin: TS 102 222's commands have '65 81' and no '64 00'. */
        return answer(out, ts_102_222(index) ? URDOS_SW_EXEC_MEMORY_PROBLEM : URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }
    /* The command commits what it began, and nothing else. */
    began = urdos_card_has_files(card) || isd_a_only;
    /* Taken before the default selection when it ran above (`early`). */
    if (!early) {
        sel_before = card->sel;
        urdos_proactive_save(card, &proactive_before);
        /* A Proof of Receipt that a secured packet left waiting goes with its command when the command does not hold. */
        ota_before = card->ota;
        memcpy(pins_before, card->pin_verified, sizeof(pins_before));
        seeded_before = card->random.seeded;
        card->part_committed = false;
        card->undone_sw = 0u;
    }
    /* A resumption option b8 scheduled at power-up (GP Amendment H v1.1 page 26), inside this command's transaction. */
    if (began && urdos_elf_resumption_due()) {
        urdos_elf_before_command(card, cmd.ins);
    }
    /* A command that is not the TERMINAL RESPONSE counts against the card's wait for it (proactive.c). */
    if (index != (int)URDOS_CMD_TERMINAL_RESPONSE) {
        urdos_proactive_waited(card);
    }
    card->switch_due = false;
    card->psmo_due = false;
    card->refresh_due = false;
    /* The implicitly selected applet of the basic channel, due since the reset (GPCS v2.4 clause 6.4.2.1.1). */
    if (began) {
        urdos_applet_rt_before_command(card);
        to_applet = to_applet && (card->sel.application == URDOS_APPLICATION_APPLET || card->sel.application == URDOS_APPLICATION_APPLET_IMPLICIT);
    }
    /*
     * What a suspended status, a terminated card usage or a terminated file leaves this command
     * (core/src/admin.h); an applet's command is no command of Table 10.5 (index URDOS_CMD_COUNT), as a domain's.
     */
    if (urdos_mask_enabled()) {
        urdos_mask_push(command_random, &masks, &masks_saved);
        masks_armed = true;
    }
    sw = urdos_admin_gate(card, index, &cmd);
    if (sw == URDOS_SW_OK) {
        /* EVENT_FIRST_COMMAND_AFTER_ATR before the first command's own triggers (TS 102 241 v18.1 6.2). */
        urdos_toolkit_first_command(card);
        urdos_file_event_begin(card);
        sw = impl->handler(card, &cmd, &resp);
        /*
         * An update by the terminal (TS 102 241 v18.1 clause 6.2), its event raised after the command. Row A169: a transfer
         * the terminal's command aborted (a SELECT, an SFI, a channel closed, a RETRIEVE DATA), whatever it answers, first;
         * and a first block of SET DATA that answers '63 F1' with the abort of another tag's transfer (NOTE 2 (3)).
         */
        if (!to_applet) {
            urdos_file_event_take_abort(card, false);
        }
        if ((sw == URDOS_SW_OK && (index == (int)URDOS_CMD_UPDATE_BINARY || index == (int)URDOS_CMD_UPDATE_RECORD ||
                                   index == (int)URDOS_CMD_INCREASE || index == (int)URDOS_CMD_SET_DATA)) ||
            (sw == URDOS_SW_WARN_MORE_EXPECTED && index == (int)URDOS_CMD_SET_DATA)) {
            urdos_file_event_take(card, false);
        }
    }
    /* EVENT_TEST_RX_APDU once the command ran, whatever its status (TS 102 241 v18.1 Annex E.2). */
    urdos_toolkit_test_apdu(card, NULL, 0u, apdu, (uint16_t)(apdu_len > 255u ? 255u : apdu_len));
    if (masks_armed) {
        urdos_mask_pop(&masks_saved);
    }
    /* A command in which a draw of masks failed does not hold; without a transaction it answers the refusal. */
    if (!began && masks.sw != URDOS_SW_OK) {
        return answer(out, (masks.sw == URDOS_SW_TECHNICAL_PROBLEM) ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_EXEC_MEMORY_UNCHANGED);
    }
    if (began && masks.sw != URDOS_SW_OK) {
        urdos_tx_abort(isd_a_only ? &card->platform->tx : urdos_card_tx(card));
    }
    if (began && (masks.sw != URDOS_SW_OK || !urdos_tx_commit(isd_a_only ? &card->platform->tx : urdos_card_tx(card)))) {
        /*
         * A session this command began or went on in rests on what is not on the storage: it ends (an off-card script
         * would otherwise run twice in one session).
         */
        if (scp != NULL || index == (int)URDOS_CMD_INITIALIZE_UPDATE) {
            urdos_domain_session_end(card, card->channel);
        }
        /* A change of the enabled profile that is not on the storage did not happen: the card stays where it is. */
        card->switch_due = false;
        card->psmo_due = false;
        card->refresh_due = false;
        /* An RSP session went on in RAM with what is not on the storage (the package's chain, the BSP's counter): it ends. */
        if (card->isdr.session.state != URDOS_RSP_IDLE) {
            urdos_rsp_end(card);
        }
        /* So does a load whose context went on in RAM past what the storage kept, and a domain's sequence. */
        urdos_sd_load_clear(card);
        urdos_sd_perso_clear(card);
        /* A retrieval or a rule under way rests on what the storage did not keep (GPD_SPE_013 clause 5, page 49). */
        urdos_ara_undo(card);
        /* A SEMS session whose command did not hold (core/src/sems.c). */
        urdos_sems_undo(card);
        /* A command that gave up the card's open profile (a memory reset deleting it) leaves it to be opened again. */
        if (card->platform != NULL && card->profile != NULL && !card->profile->open) {
            (void)urdos_card_mount_current(card);
        }
        /*
         * What the command wrote is not on the storage, so it did not happen: what it selected
         * and which PIN it verified goes with it. '64 00' is "state of non-volatile memory
         * unchanged", which Table 10.16 gives every command. A PIN command whose attempt was
         * counted on the storage before this is the one case where the memory did change:
         * '65 81', which the columns of the five PIN commands hold. An ENVELOPE whose secured
         * packet ran a PIN command in a remote management session changed it the same way, but
         * its column has no '65 81': '65 00', "memory changed", which it has.
         */
        card->sel = sel_before;
        memcpy(card->pin_verified, pins_before, sizeof(pins_before));
        /* And what it did to the proactive session: the end of a command, the wait for one. */
        {
            uint8_t suspended_now = card->toolkit.suspended;

            urdos_proactive_restore(card, &proactive_before);
            /*
             * And the applet it suspended in send(), whose frames rest on writes that
             * are undone, is dropped (urdos/toolkit.h urdos_toolkit_undo_suspension).
             */
            urdos_toolkit_undo_suspension(card, suspended_now);
        }
        urdos_ota_restore(card, &ota_before);
        /*
         * A generator instantiated in this command rests on a seed that is still on the storage:
         * it goes too, or the next card session would start from the same seed and give the same bytes.
         */
        if (!seeded_before) {
            urdos_random_clear(&card->random);
        }
        urdos_pending_clear(card);
        /* The generator in its error state (a draw of masks that failed) is a technical problem, '6F 00'. */
        if (masks.sw == URDOS_SW_TECHNICAL_PROBLEM) {
            return answer(out, URDOS_SW_TECHNICAL_PROBLEM);
        }
        /*
         * TS 102 222 v17.1 Tables 6, 9 and 19 have no '64 00': their commands say "memory problem", '65 81', what the
         * storage did not take being undone all the same.
         */
        if (ts_102_222(index)) {
            return answer(out, URDOS_SW_EXEC_MEMORY_PROBLEM);
        }
        /* GAP5 (U-S17): the handler said why, for this command; nothing of it was kept. */
        if (card->undone_sw != 0u && !card->part_committed && card->undone_ins == cmd.ins) {
            return answer(out, card->undone_sw);
        }
        if (!card->part_committed) {
            return answer(out, URDOS_SW_EXEC_MEMORY_UNCHANGED);
        }
        return answer(out, (index == (int)URDOS_CMD_ENVELOPE) ? URDOS_SW_EXEC_MEMORY_CHANGED : URDOS_SW_EXEC_MEMORY_PROBLEM);
    }
    /* A424: the work after the commit under masks of its own (after_random). */
    if (masks_armed) {
        masks.sw = URDOS_SW_OK;
        urdos_mask_push(after_random, &masks, &masks_saved);
    }
    /* An SCP11c session this command closed leaves its objects pending completion to be deleted now. */
    scp11c_sweep(card);
    /*
     * The command holds: an outcome it brought goes to its owner, and the applications get their turn
     * (core/src/toolkit.c), before its status is made, so that a command one of them issues now is
     * announced by it. A change of the enabled profile it wrote is carried out first: the card is then the target's.
     */
    if (card->switch_due) {
        bool same_slot = false;

        /*
         * MEP: a change the command made on another eSIM Port is that port's card's to carry out (card_look); this port,
         * whose slot is the one it has open, changes nothing.
         */
        if (urdos_card_beside(card) && (same_slot_open(card, &same_slot) || (same_slot && card->profile->open))) {
            card->switch_due = false;
        } else {
            urdos_card_after_switch(card);
        }
    }
    /*
     * An eUICC Package's deletions ("to be deleted", SGP.32 v1.3 clause 3.3.1 step 8b) once its command holds, in a
     * transaction of their own; nothing while its REFRESH is awaited (urdos_isdr_refresh_ended carries them out then).
     */
    if (card->psmo_due) {
        card->psmo_due = false;
        (void)urdos_psmo_carry_out(card);
    }
    urdos_ota_held(card);
    card->toolkit.status = index == (int)URDOS_CMD_STATUS;
    if (index == (int)URDOS_CMD_TERMINAL_RESPONSE) {
        urdos_toolkit_after_command(card, cmd.data, cmd.data_len);
    } else if (index != (int)URDOS_CMD_SUSPEND_UICC || cmd.p1 != 0x00u || sw != URDOS_SW_OK) {
        /* After a suspension "the UICC is not allowed to respond with '91 XX'" (TS 102 221 v18.4 clause 11.1.22.2.2): no turn. */
        urdos_toolkit_after_command(card, NULL, 0u);
    }
    if (masks_armed) {
        urdos_mask_pop(&masks_saved);
    }

    /*
     * The R-MAC is over the command's own status (Amendment D v1.1.2 clause 6.2.5):
     * protected here, before it becomes '61 XX', and never announced as '91 XX',
     * which the host could not verify. A response that does not fit is none: '64 00'.
     */
    if (scp != NULL) {
        size_t n = resp.len;
        uint8_t sw1 = (uint8_t)(sw >> 8);

        rmac = (urdos_scp03_level(scp) & URDOS_SCP03_R_MAC) != 0u && (sw == URDOS_SW_OK || sw1 == 0x62u || sw1 == 0x63u);
        if (!urdos_scp03_wrap(scp, resp.buf, &n, URDOS_RESPONSE_MAX, sw)) {
            n = 0u;
            sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
            rmac = false;
        }
        resp.len = (uint16_t)n;
    }
    if (index == (int)URDOS_CMD_GET_RESPONSE) {
        if (sw != URDOS_SW_OK) {
            urdos_pending_clear(card);
            return answer(out, sw);
        }
        return urdos_pending_deliver(card, cmd.p3, out);
    }
    if (resp.len == 0u || !sw_allows_data(sw)) {
        return answer(out, rmac ? sw : urdos_proactive_status(card, index, sw));
    }
    if ((to_applet ? cmd.data_len == 0u && cmd.has_p3 : urdos_p3_is_le_header(impl->p3_use, cmd.p1, cmd.p2)) && !wrapped) {
        /*
         * A FETCH whose Le takes at least part of the command gives it to the terminal now: it is
         * fetched, and the status after it is no longer '91 XX'. One answered '6C xx' leaves it waiting.
         */
        if (index == (int)URDOS_CMD_FETCH && sw == URDOS_SW_OK && ((cmd.p3 == 0u) ? 256u : cmd.p3) <= resp.len) {
            urdos_proactive_fetched(card);
        }
        /* Case 2: the data goes out under the rules of clause 7.3.1.1.5.1, with this command's status. */
        urdos_pending_set(card, resp.buf, resp.len, sw);
        card->pending_rmac = rmac;
        card->pending_index = (uint8_t)index;
        return urdos_pending_deliver(card, cmd.p3, out);
    }
    /*
     * Case 4, clause 7.3.1.1.5.2: '61 xx' after normal processing; a warning or an
     * application status goes out as it is and the data waits for GET RESPONSE.
     * The status after that GET RESPONSE is its own (clause 7.3.1.1.0).
     */
    /*
     * A domain's warning with data (GET STATUS's '63 10', GPCS v2.4 clause 11.4.3.2): '61 XX', and the warning
     * is the status the GET RESPONSE gives with the data. The host gets both,
     * and an R-MAC over the warning (Amendment D v1.1.2 clause 6.2.5) verifies against the status it comes with.
     */
    if (card->domain_row != (uint8_t)URDOS_RAM_COUNT && sw != URDOS_SW_OK) {
        urdos_pending_set(card, resp.buf, resp.len, sw);
        card->pending_rmac = rmac;
        card->pending_index = (uint8_t)index;
        return answer(out, URDOS_SW_RESPONSE_LENGTH(resp.len));
    }
    urdos_pending_set(card, resp.buf, resp.len, URDOS_SW_OK);
    card->pending_rmac = rmac;
    card->pending_index = (uint8_t)index;
    if (sw == URDOS_SW_OK) {
        return answer(out, URDOS_SW_RESPONSE_LENGTH(resp.len));
    }
    return answer(out, rmac ? sw : urdos_proactive_status(card, index, sw));
}

/* The selection of a channel: the live one for the current channel, the table's for the others (cmd_channel.c). */
static const urdos_selection *selection_of(const urdos_card *card, uint8_t channel)
{
    return (channel == card->channel) ? &card->sel : &card->channels[channel];
}

/*
 * The commands that are the card's whatever application a channel has selected, which no domain's session sees:
 * SELECT [by name] and MANAGE CHANNEL, which GPCS v2.4 clause 11.9.1 and clause 10.2.3 give to the OPEN (they
 * end a session and could not if the session refused them), and the toolkit's commands, which the terminal sends
 * to the UICC (TS 102 221 v18.4 clause 14, TS 102 223 v18.3 clause 6). Their class carries no secure messaging.
 */
static bool runtime_command(const uint8_t *apdu, urdos_cla cla)
{
    uint8_t ins = apdu[1];

    if (cla.secure_messaging) {
        return false;
    }
    if (cla.group == URDOS_CLA_GROUP_INTERINDUSTRY) {
        return (ins == urdos_ins_rows[URDOS_CMD_SELECT].ins && apdu[2] == 0x04u) || ins == urdos_ins_rows[URDOS_CMD_MANAGE_CHANNEL].ins;
    }
    /* And STATUS, the terminal's poll (TS 102 221 v18.4 clauses 14.5.2 and 14.6.2), by its P1. */
    return apdu[0] == 0x80u &&
           (ins == urdos_ins_rows[URDOS_CMD_TERMINAL_PROFILE].ins || ins == urdos_ins_rows[URDOS_CMD_ENVELOPE].ins ||
            ins == urdos_ins_rows[URDOS_CMD_FETCH].ins || ins == urdos_ins_rows[URDOS_CMD_TERMINAL_RESPONSE].ins ||
            (ins == urdos_ins_rows[URDOS_CMD_STATUS].ins && !urdos_sd_status_is_get_status(apdu[2])));
}

/*
 * Whether the command whose header this is carries a C-MAC in its data field, as card_apdu routes it: a domain
 * of the profile selected on the command's channel, and not the transport's GET RESPONSE (the card's runtime
 * commands have no class with secure messaging and none is EXTERNAL AUTHENTICATE); then EXTERNAL AUTHENTICATE of
 * a GlobalPlatform class (GPC Amendment D v1.1.2 Table 7-5: Lc '10', "Host cryptogram and MAC", Le not present),
 * or a class with secure messaging while that channel's session is at a level with C-MAC (clause 6.2.4: "The
 * length of the command message (Lc) shall be incremented by 8 to indicate the inclusion of the C-MAC in the
 * data field"). On the wire such a command is case 3 or 4 whatever its plain case, so its P3 is Lc (TS 102 221
 * v18.4 clauses 7.3.1.1.3 and 7.3.1.1.4) and the card sends the ACK for its data. A class without secure
 * messaging is judged by its own case inside the session too, which then refuses it for want of a C-MAC (clause
 * 5.6): a terminal's plain case 1 or 2 command is never left waiting for data it does not send (T0's D1).
 */
static bool carries_c_mac(const urdos_card *card, const uint8_t header[5], urdos_cla cla)
{
    const urdos_selection *sel = selection_of(card, cla.channel);
    const urdos_scp03 *scp;

    /*
     * Or the LwM2M Bootstrap application on the channel (core/src/lwm2m.c
     * urdos_lwm2m_secured), whose SCP03 session card_apdu takes as a domain's (Amendment D
     * v1.1.2, OMA LwM2M Core V1.2.2 Appendix H); its slot is found below as a domain's is.
     */
    /* Or the ISD-R with its key sets (urdos/sd_isdr.h), its session's slot found the same way. */
    /* Row A322: or the ECASD with its EUM key set (urdos/ecasd.h). */
    if ((sel->application != URDOS_APPLICATION_SD && !urdos_lwm2m_secured(card, sel) && !urdos_sd_isdr_selected(sel) && !urdos_ecasd_selected(sel)) ||
        (cla.group == URDOS_CLA_GROUP_INTERINDUSTRY && header[1] == urdos_ins_rows[URDOS_CMD_GET_RESPONSE].ins)) {
        return false;
    }
    if (cla.group == URDOS_CLA_GROUP_PROPRIETARY && header[1] == URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE) {
        return true;
    }
    if (!cla.secure_messaging) {
        return false;
    }
    /* The channel's session slot, found as urdos_domain_session_of finds it (domain.c's own lookup). */
    scp = urdos_domain_session_peek(card, cla.channel);
    return scp != NULL && (urdos_scp03_level(scp) & URDOS_SCP03_C_MAC) != 0u;
}

#ifndef URDOS_BENCH_POWER
#define URDOS_BENCH_POWER 0
#endif
#if URDOS_BENCH_POWER
#include "urdos/bench_power.h"
#endif

bool urdos_card_p3_is_le(const urdos_card *card, const uint8_t header[5])
{
    urdos_cla cla = urdos_cla_decode(header[0]);
    int index;

    /* A TERMINATED card answers '6E 00' on the header alone: its status in place of the procedure byte. */
    if (urdos_card_terminated(card)) {
        return true;
    }
#if URDOS_BENCH_POWER
    /* UX-57: the bench's command, whose class the card has no row for; its load brings data. */
    if (urdos_bench_claims(card->bench, header, 5u)) {
        return urdos_bench_p3_is_le(header);
    }
#endif
    if (cla.group == URDOS_CLA_GROUP_NONE || cla.group == URDOS_CLA_GROUP_AX || !urdos_channel_is_open(card, cla.channel)) {
        return true;
    }
    /* A command that carries a C-MAC in its data field brings data whatever its plain case. */
    if (carries_c_mac(card, header, cla)) {
        return false;
    }
    /* Any other class with secure messaging is refused on its header ('68 82', or '69 82' by an aborted session). */
    if (cla.secure_messaging) {
        return true;
    }
    /*
     * A command of the channel's applet. The card has the header alone here (T=0),
     * and whether P3 is Lc or Le is the applet's to say at its first APDU call:
     * until the T=0 layer can wait for that, P3 = '00' is Le and any other is Lc.
     */
    if (urdos_applet_rt_routes(card, header, 4u, runtime_command(header, cla))) {
        return header[4] == 0u;
    }
    /*
     * The basic channel's implicitly selected applet, due since the reset, is selected before the command is
     * routed (dispatch); over T=0 its header comes first and is judged as that applet's routing will judge it
     * once selected (an implicit selection takes a proprietary class whose class and instruction
     * have no row of Table 10.5). tests/test_sems_k47.c holds the two to each other for every instruction.
     */
    if (cla.channel == 0u && cla.group == URDOS_CLA_GROUP_PROPRIETARY && !runtime_command(header, cla) &&
        urdos_find_command(cla, header[0], header[1]) < 0 && default_first(card)) {
        return header[4] == 0u;
    }
    /* A command to the OS update application: GET DATA's fifth byte is Le, STORE DATA's Lc. */
    if (cla.group == URDOS_CLA_GROUP_PROPRIETARY && urdos_osu_routes(selection_of(card, cla.channel)) && !runtime_command(header, cla)) {
        return urdos_osu_p3_is_le(header[1]);
    }
    /* A command to an access rule application: GET DATA [All], [Refresh tag] and [Next] carry Le (GPD_SPE_013 Table 4-1). */
    if (cla.group == URDOS_CLA_GROUP_PROPRIETARY && !cla.secure_messaging && urdos_ara_selected(selection_of(card, cla.channel)) &&
        !runtime_command(header, cla)) {
        return urdos_ara_p3_is_le(header[1], header[2], header[3]);
    }
    /* A command to the SEMS Application: GET DATA's fifth byte is Le (GP Amendment I v1.2 Table 6-1). */
    if (cla.group == URDOS_CLA_GROUP_PROPRIETARY && !cla.secure_messaging && urdos_sems_selected(selection_of(card, cla.channel)) &&
        !runtime_command(header, cla)) {
        return urdos_sems_p3_is_le(header[1]);
    }
    /*
     * As urdos_card_apdu chooses it: a domain of the profile selected, the GlobalPlatform class,
     * a command the domain has. The command's channel's selection: over T=0 the header comes
     * before urdos_channel_enter, and card->sel is still the previous command's channel's.
     */
    /*
     * Row A2, A3, A8: GET DATA at the ISD-R and at the ECASD, with or without their key sets and with either class,
     * its P3 from the row of its tag as dispatch takes it: '2F00' and the other tags of a case 4 command carry data.
     */
    if ((selection_of(card, cla.channel)->application == URDOS_APPLICATION_ISD_R ||
         selection_of(card, cla.channel)->application == URDOS_APPLICATION_ECASD) &&
        (cla.group == URDOS_CLA_GROUP_PROPRIETARY || cla.group == URDOS_CLA_GROUP_INTERINDUSTRY) && header[1] == URDOS_ISDR_INS_GET_DATA) {
        return urdos_ram_p3_is_le(sd_row_of(header[1], header[2], header[3]));
    }
    if (selection_of(card, cla.channel)->application == URDOS_APPLICATION_SD &&
        /* Row A11: GET DATA with an ISO class too, as dispatch takes it. */
        (cla.group == URDOS_CLA_GROUP_PROPRIETARY || (cla.group == URDOS_CLA_GROUP_INTERINDUSTRY && header[1] == URDOS_ISDR_INS_GET_DATA))) {
        urdos_ram_command row = sd_row_of(header[1], header[2], header[3]);

        if (row != URDOS_RAM_COUNT && urdos_domain_handler((int)row) != NULL &&
            (row != URDOS_RAM_GET_STATUS || urdos_sd_status_is_get_status(header[2]))) {
            return urdos_ram_p3_is_le(row);
        }
        /* MANAGE ELF UPGRADE carries data (GP Amendment H v1.1 Table 4-1). */
        if (row == URDOS_RAM_COUNT && header[1] == URDOS_ELF_INS && urdos_elf_upgrade_on()) {
            return false;
        }
        /* A102: INTERNAL AUTHENTICATE carries data (GP Amendment F v1.2 Table 6-22). */
        if (header[1] == URDOS_SCP11_INS_INTERNAL_AUTHENTICATE || header[1] == URDOS_SCP11_INS_PERFORM_SECURITY_OPERATION ||
            (header[1] == URDOS_SCP11_INS_MUTUAL_AUTHENTICATE && header[3] != 0x00u)) {
            return false;
        }
    }
    index = urdos_find_command(cla, header[0], header[1]);
    /* The secure channel's commands without the build's claim are refused on their header, '6D 00'. */
    if (index < 0 || urdos_cmd_impls[index].handler == NULL || secure_channel_unclaimed(card, index)) {
        return true;
    }
    return urdos_p3_is_le_header(urdos_cmd_impls[index].p3_use, header[2], header[3]);
}

static size_t card_apdu(urdos_card *card, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap)
{
    uint8_t plain[URDOS_SCP03_COMMAND_MAX];
    urdos_scp03 idle;
    urdos_scp03 *scp;
    urdos_scp03_step step;
    urdos_sw sw = URDOS_SW_OK;
    urdos_cla cla;
    size_t len = apdu_len;
    size_t n;
    bool wrapped;

    if (!card->powered || out_cap < URDOS_RESPONSE_MAX + 2u || apdu_len < 4u || apdu_len > sizeof(plain)) {
        return dispatch(card, apdu, apdu_len, out, out_cap, NULL, false);
    }
    cla = urdos_cla_decode(apdu[0]);
    if (cla.group == URDOS_CLA_GROUP_NONE || cla.group == URDOS_CLA_GROUP_AX || !urdos_channel_is_open(card, cla.channel) ||
        (selection_of(card, cla.channel)->application != URDOS_APPLICATION_SD &&
         !urdos_lwm2m_secured(card, selection_of(card, cla.channel)) &&
         /*
          * The ISD-R with its key sets, once INITIALIZE UPDATE made its session's slot; without one every
          * command goes to dispatch as it did before the record (its ES10 functions, SGP.22 v2.7 clause 5.7.2).
          */
         !(urdos_sd_isdr_selected(selection_of(card, cla.channel)) && urdos_domain_session_peek(card, cla.channel) != NULL) &&
         /* Row A322: the ECASD with its EUM key set the same way: without a session every command is what it was. */
         !(urdos_ecasd_selected(selection_of(card, cla.channel)) && urdos_domain_session_peek(card, cla.channel) != NULL)) ||
        runtime_command(apdu, cla)) {
        return dispatch(card, apdu, apdu_len, out, out_cap, NULL, false);
    }
    /*
     * A security domain of the profile is selected on the channel: inside a session the command is held to the level
     * "regardless of the command secure messaging indicator" (Amendment D v1.1.2 clause 5.6), in the order of
     * urdos_scp03_command. With no session a domain still has one of zeroes, which lets every command through as it is.
     */
    scp = urdos_domain_session_of(card, cla.channel);
    memset(&idle, 0, sizeof(idle));
    if (scp == NULL) {
        scp = &idle;
    }
    /*
     * A chain of DELETE, INSTALL or PUT KEY under the session at C-MAC is protected as one command (GPCS
     * v2.4 clause 11.1.5.1): its parts are kept as they came, the last makes that command (core/src/sd_chain.c).
     */
    {
        uint8_t header[4];
        urdos_sd_chain_step chain = urdos_sd_chain_wire(card, scp, cla.channel, apdu, apdu_len, header, &sw);

        if (chain == URDOS_SD_CHAIN_ANSWERED) {
            urdos_channel_enter(card, cla.channel);
            urdos_pending_clear(card);
            return answer(out, (sw == URDOS_SW_OK) ? urdos_proactive_status(card, (int)URDOS_CMD_COUNT, sw) : sw);
        }
        if (chain == URDOS_SD_CHAIN_WHOLE) {
            n = dispatch(card, header, sizeof(header), out, out_cap, scp, true);
            urdos_sd_chain_done(card);
            return n;
        }
    }
    memcpy(plain, apdu, apdu_len);
    /* The level of the command, before the library takes it: a session it then ends by itself had it all the same. */
    wrapped = (urdos_scp03_level(scp) & URDOS_SCP03_C_MAC) != 0u;
    /*
     * UICCC-07, CIC-08, SCP03D: CIC v2.1 clause 5.4.2.1 (page 43): "If the card is in Life Cycle State
     * SECURED or CARD_LOCKED, then this parameter shall indicate a security level of C_MAC or higher ... If
     * not, a response of '6985'". The card is SECURED and keeps no earlier state (core/src/sd_status.c).
     */
    step = urdos_scp03_command(scp, true, plain, &len, &sw);
    /*
     * A session the library ended (a refused EXTERNAL AUTHENTICATE, an initiation another command followed, the
     * INITIALIZE UPDATE that begins the next) holds its slot no longer; an aborted one does, until it is terminated.
     */
    if (scp != &idle && scp->state == URDOS_SCP03_NONE) {
        urdos_domain_session_end(card, cla.channel);
        scp = &idle;
    }
    if (step == URDOS_SCP03_STEP_ANSWERED) {
        /* EXTERNAL AUTHENTICATE, or a command the session refused: the status alone, its response never protected. */
        urdos_channel_enter(card, cla.channel);
        urdos_pending_clear(card);
        /* A session opened on a key set GP Amendment A v1.2 scenario #4 made disables the mechanism. */
        if (sw == URDOS_SW_OK && apdu_len >= 2u && apdu[1] == URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE) {
            urdos_casd_confirm(card, cla.channel);
        }
        n = answer(out, (sw == URDOS_SW_OK) ? urdos_proactive_status(card, (int)URDOS_CMD_COUNT, sw) : sw);
    } else if (step == URDOS_SCP03_STEP_TRANSPORT) {
        n = dispatch(card, apdu, apdu_len, out, out_cap, NULL, false);
    } else if (step == URDOS_SCP03_STEP_COMMAND && scp != &idle) {
        n = dispatch(card, plain, len, out, out_cap, scp, wrapped);
    } else {
        n = dispatch(card, plain, len, out, out_cap, NULL, false);
    }
    urdos_wipe(plain, sizeof(plain));
    urdos_wipe(&idle, sizeof(idle));
    return n;
}

/*
 * TS 102 484 v11.2 clause 7.4: "If the message is valid then the ... UICC application that has decoded the message shall
 * action the APDU". The APDU a TRANSACT DATA brought runs as a command of its own once that TRANSACT DATA has answered,
 * and its response goes back sealed (core/src/sc484_data.c); the levels of clause 5.2 and the GET RESPONSE of each are a
 * bounded number of steps. What the TRANSACT DATA answered is replaced by the status of the transfer, '92 XX'.
 */
static size_t secured_apdus(urdos_card *card, uint8_t *out, size_t out_cap, size_t n)
{
    uint8_t command[URDOS_COMMAND_MAX + 1u];
    uint8_t response[URDOS_RESPONSE_MAX + 2u];
    size_t len;
    size_t done;
    unsigned step;

    for (step = 0u; step < URDOS_SC484_STEPS && (len = urdos_sc484_next(card, command, sizeof(command))) != 0u; step++) {
        urdos_sc484_answer(card, response, card_apdu(card, command, len, response, sizeof(response)));
    }
    done = urdos_sc484_finish(card, out, out_cap);
    urdos_wipe(command, sizeof(command));
    urdos_wipe(response, sizeof(response));
    return (done != 0u) ? done : n;
}

/*
 * A TERMINATED card answers every command '6E 00', before its class byte is read: "Class not supported"
 * (TS 102 221 v18.4 clause 10.2.1.5.0, Table 10.11, page 83), the one error Table 10.16 (pages 85 and 86)
 * gives every command of the UICC; '69 85' is not in 14 of its 33 columns. The command that reached the
 * limit gets no answer of its own, whichever way it took through the card: what it made is not let out.
 */
/*
 * MEP: whether the slot the card opened last is the one its eSIM Port shows now (none shown: a card without
 * files), and whether it is still open as it was (not closed since, not a view that may be stale).
 */
static bool same_slot_open(const urdos_card *card, bool *same_slot)
{
    uint16_t slot = URDOS_SLOT_NONE;
    bool enabled = false;

    if (!urdos_platform_current_on(card->platform, card->mep_port, &slot, &enabled)) {
        slot = URDOS_SLOT_NONE;
    }
    *same_slot = card->profile->slot == slot;
    return *same_slot && card->profile->open && !card->profile->view;
}

/*
 * MEP: before each command of a card that is one eSIM Port of several. A command on another port, or another port's
 * start, may have changed what this port shows (a DisableProfile sent on another port while CAT is not initialised here,
 * SGP.22 v3.1 clause 2.12 and 5.7.17; an eUICCMemoryReset; an abort): when the platform's count moved, the port's slot is
 * read again. Another slot is a change of the profile enabled on this port, carried out as at a switch
 * (urdos_card_after_switch: "reset the PIN status", the MF "on the basic logical channel", the channels of the old
 * profile's applications closed, clause 5.7.17); the same slot that is not open any more (an undone command closed it), or
 * a view of the default file system, is mounted again with nothing else changed. A change this port waits a reset for
 * (port_held) is left to the reset, while what it holds is open. Kept out of its caller (GCC's noinline), so that its registers are not on the stack of
 * urdos_card_apdu, which is on the deepest chain of the board's firmware (tools/stack_depth.py).
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void card_look(urdos_card *card)
{
    bool same_slot = false;

    if (card->platform == NULL || card->profile == NULL || !card->powered || !urdos_card_beside(card)) {
        return;
    }
    if (card->port_held) {
        if (card->profile->open) {
            return;
        }
        /*
         * What the port held is closed (an eUICCMemoryReset deleted it, from this port or another, core/src/
         * isdr.c): the hold ends with it, and the port shows what the registry has on it now. The close came with the
         * deletion or with the undoing of the reset's transaction, each of which moved the platform's count.
         */
        card->port_held = false;
    }
    if (card->platform_moves == card->platform->moves) {
        return;
    }
    card->platform_moves = card->platform->moves;
    if (same_slot_open(card, &same_slot)) {
        return;
    }
    if (same_slot) {
        /*
         * The slot came back to the port (a memory reset whose transaction did not hold closed it, reset_other_port in
         * core/src/isdr.c): mounted again, and the REFRESH that reset had asked of this port goes with it.
         */
        card->refresh_due = false;
        card->isdr.refresh_reset = false;
        (void)urdos_card_mount_current(card);
        return;
    }
    urdos_card_after_switch(card);
}

static size_t card_command(urdos_card *card, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap)
{
    size_t n;

    if (urdos_card_terminated(card)) {
        wipe_card(card);
        return (card->powered && out_cap >= 2u) ? answer(out, URDOS_SW_CLA_NOT_SUPPORTED) : 0u;
    }
    card_look(card);
#if URDOS_BENCH_POWER
    /*
     * UX-57: the bench's command, before the card's transaction, masks and random numbers: it reads the board
     * and loads it, and changes nothing of the card's (no file, no store page, no selection, no seed).
     */
    if (urdos_bench_claims(card->bench, apdu, apdu_len)) {
        if (!card->powered) {
            return 0u;
        }
        /* UX-92: the self-test runs on the card, its generator and its entropy source. */
        if (apdu[3] == URDOS_BENCH_P2_SELF_TEST) {
            return urdos_bench_self_test(card, apdu, apdu_len, out, out_cap);
        }
        return urdos_bench_apdu(card->bench, apdu, apdu_len, out, out_cap);
    }
#endif
    /*
     * The secure channel's inner APDUs run after the command that carried them; then the
     * store's alarm (row C25) for every command of this exchange, before the TERMINATED
     * check, so that a count at the limit ends the card before the answer leaves.
     */
    n = secured_apdus(card, out, out_cap, card_apdu(card, apdu, apdu_len, out, out_cap));
    store_alarm(card);
    if (urdos_card_terminated(card)) {
        wipe_card(card);
        urdos_wipe(out, out_cap);
        return (card->powered && out_cap >= 2u) ? answer(out, URDOS_SW_CLA_NOT_SUPPORTED) : 0u;
    }
    return n;
}

/* Every command, the bench's among them, counted and sampled while it runs in a build with the option (UX-57). */
size_t urdos_card_apdu(urdos_card *card, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap)
{
#if URDOS_BENCH_POWER
    urdos_bench *bench = card->bench;
    size_t n;

    urdos_bench_command_begin(bench);
    n = card_command(card, apdu, apdu_len, out, out_cap);
    urdos_bench_command_end(bench);
    return n;
#else
    return card_command(card, apdu, apdu_len, out, out_cap);
#endif
}
