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
 * UrdOS on the Raspberry Pi Pico 2: the card at the end of the USB link (docs/usb-link.md).
 *
 * USB CDC through the SDK's stdio driver with the translation of line ends
 * switched off, so that every octet of a frame passes as it is; the store in
 * the flash's last 1.5 MB (board.h); the core's card answering each frame.
 * The link's code is the core's, the same the workstation's --serve-link
 * runs. Built as an ELF for its sizes; this build flashes nothing.
 *
 * Not measured yet, because that needs the board: the stack depth (the SDK gives the main stack
 * the 8 KB of scratch memory), the time a sector erase holds the USB interrupts off, the noise.
 */
#include <stdio.h>
#include <string.h>

#include "hardware/flash.h"
#include "pico/flash.h"
#include "hardware/resets.h"
#include "hardware/sync.h"
#include "hardware/structs/trng.h"
#include "pico/platform/sections.h"
#include "pico/stdlib.h"
/*
 * The release build (CMake URDOS_RELEASE, the meson option pico2_release of the cross build): no
 * stdio over USB and so no USB link, no display, the waits asleep (__wfi), the contacts' code in RAM.
 */
#ifndef URDOS_PICO2_RELEASE
#define URDOS_PICO2_RELEASE 0
#endif
#if !URDOS_PICO2_RELEASE
#include "pico/stdio_usb.h"
#endif

#include "board.h"
#include "contact.h"
#include "display_text.h"
#include "oled.h"
#include "start.h"
#include "urdos/card.h"
#include "urdos/entropy.h"
#include "urdos/applet_rt.h"
#include "urdos/link.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/selftest.h"
#include "urdos/lifecycle.h"
#include "urdos/store.h"
#ifndef URDOS_OS_UPDATE
#define URDOS_OS_UPDATE 0
#endif
#if URDOS_OS_UPDATE
#include "hardware/watchdog.h"
#include "osboot.h"
#endif
#ifndef URDOS_IPAE
#define URDOS_IPAE 1
#endif
#if URDOS_IPAE
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/toolkit.h"
#endif
/*
 * The SCP81 application in the board's list, after the build's own, so that Administration Sessions
 * and the polling per security domain run on the board as on the workstation (ports/host/main.c).
 */
#include "urdos/bip.h"
#include "urdos/scp81.h"
#include "urdos/toolkit.h"
/* The IPAe with its ESipa client first (CMake URDOS_IPAE, on by default; OFF: none). */
/*
 * The BIP agent (core/src/cattp_link.c; the PUSH of TS 102 226 and the sessions it drives) in every
 * default build, after SCP81 as the every-option list orders them. The IPAe stays first: the runtime
 * gives the proactive slot to the applications in this order, and the IPAe's attempts are the card's own
 * polling. The three ask for their events together (one SET UP EVENT LIST, the union, core/src/toolkit.c
 * events_asked) and each reads only the channel it opened; a terminal with fewer channels than they want
 * answers the later OPEN CHANNEL '3A 01', which each takes as a failure of that attempt.
 */
static const urdos_toolkit_application *const board_applications[] = {
#if URDOS_IPAE
    &urdos_ipae_application,
#endif
    &urdos_scp81_application, &urdos_bip_agent_application, NULL
};
#ifndef URDOS_BENCH_POWER
#define URDOS_BENCH_POWER 0
#endif
#if URDOS_BENCH_POWER
/* Register page UX-57: the power bench, in a build with CMake URDOS_BENCH_POWER=ON only (bench.h). */
#include "bench.h"
#endif
#ifndef URDOS_EVERY_OPTION
#define URDOS_EVERY_OPTION 0
#endif
#if URDOS_EVERY_OPTION
#include "urdos/bip.h"
#include "urdos/ecat.h"
#include "urdos/hpsim.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_pairing.h"
/*
 * The build with every option on (CMake URDOS_EVERY_OPTION, which sets URDOS_IPAE and
 * URDOS_OS_UPDATE too) lists every toolkit application of the core, the IPAe with its ESipa client,
 * the USAT interpreter (urdos_ui_application), SCWS, the HPSIM, SCP81, the eCAT client, the USAT
 * pairing and the BIP agent; the LwM2M bootstrap is the core's in every build. Built for its size
 * and its stack only: whether the applications run together on the board is not settled here.
 */
/*
 * The USAT Interpreter, the SCWS local server and the eCAT client each with its
 * own option (URDOS_USAT_INTERPRETER, URDOS_SCWS_LOCAL, URDOS_ECAT; on with
 * URDOS_EVERY_OPTION), listed and given their RAM (app_ram.c) only with it.
 */
#include "app_ram.h"
static const urdos_toolkit_application *const every_application[] = {
    &urdos_ipae_application,
#if URDOS_USAT_INTERPRETER
    &urdos_ui_application,
#endif
#if URDOS_SCWS_LOCAL
    &urdos_scws_application,
#endif
    &urdos_hpsim_application, &urdos_scp81_application,
#if URDOS_ECAT
    &urdos_ecat_application,
#endif
    &urdos_usat_pairing_application, &urdos_bip_agent_application, NULL,
};
/*
 * Row A223: the USAT Interpreter's receiver for the TAR range 'B2 00 00' to 'B2 00 FF' (TS 31.114 v8.0.0
 * Table 5.1; ETSI TS 101 220 TAR allocation), without which no message of its reaches it.
 */
static const urdos_ota_range_receiver *const every_range_receiver[] = {
#if URDOS_USAT_INTERPRETER
    &urdos_ui_receiver,
#endif
    NULL
};
#endif

/* The logical pages of the store: as many as the workstation's flash file has (ports/host/flash.h), so that one image serves both. */
#define LOGICAL_MAX 6144u

/*
 * The largest objects of the board (g_card, g_map, the tables of the platform, the profile and an installation,
 * g_install, and in the development build main's link frames: 257 615 octets there, 159 256 in the release build) are in
 * .uninitialized_data, not .bss. The SDK's crt0 clears .bss word by word before main (about five cycles a word), on the
 * ring oscillator the boot ROM left running: 4.6 to 19.6 MHz on A2, 18.4 to 96 MHz on A3 and A4 (RP2350 datasheet r9
 * clause 8.3.1, p512). pw1's 0.32 MB of .bss took some 21 to 88 ms there on A2 and 4 to 22 ms on A3 and A4 (expected, not
 * measured) before the contacts were armed, against an ATR owed 8 ms after RST at 5 MHz. zero_late clears them once the
 * first ATR had its chance (start_mount), before anything reads them.
 */
static urdos_card __uninitialized_ram(g_card);
/* The board's card: the build's capabilities with board.h's electrical description (pico2_features). */
static urdos_features g_board_features;
static urdos_store g_store;
static urdos_fs g_fs;
static uint16_t __uninitialized_ram(g_map)[2u * LOGICAL_MAX];
/* The platform's room at most, as the workstation's image tool shapes it (ports/host/slot.h): 4 KB of table. */
#define PLATFORM_ROOM_MAX 2048u
static urdos_platform g_platform;
static urdos_profile g_profile;
static uint16_t __uninitialized_ram(g_platform_table)[PLATFORM_ROOM_MAX];
static uint8_t g_bitmap[(LOGICAL_MAX + 7u) / 8u];
static uint16_t __uninitialized_ram(g_profile_table)[LOGICAL_MAX];
/*
 * Where a download installs (urdos_card.place, core/src/rsp_session.c): a profile beside the card's, its table and file
 * system, and the package interpreter's state; capacities as the workstation's (ports/host/main.c).
 */
static urdos_profile g_install_profile;
static uint16_t __uninitialized_ram(g_install_table)[LOGICAL_MAX];
static urdos_fs g_install_fs;
static urdos_install __uninitialized_ram(g_install);
static urdos_install_place g_place = { &g_install_profile, g_install_table, LOGICAL_MAX, &g_install_fs, &g_install, 768u, URDOS_PIN_SLOTS, 32u };

/*
 * The applet runtime (subprojects/urdos-rt), as the workstation gives it on a flash file (urdos/applet_rt.h
 * urdos_applet_rt_port): the runtime, the fault response's latch (so that a fault a countermeasure of the
 * runtime detects is counted toward termination, UX-05), for the ISD-A and the enabled profile an area of
 * each kind with a table of 256 units (the image tool's rooms: 256 for a heap, 128 for a package area), and
 * the file views' storage. Without it card->applet_rt is NULL and no applet loads or runs.
 */
static void applet_rt_give(void)
{
    urdos_card_set_applet_rt(&g_card, urdos_applet_rt_port(false));
}

typedef struct {
    uint32_t offset;
    const uint8_t *data;
    size_t len;
} flash_job;

/*
 * Read through the execute-in-place window; the SDK flushes its cache after every program
 * and erase. While the board starts, every read serves the contacts first: the mount reads
 * every page of the store, so a reset, a PPS or a header is looked at between two pages.
 */
static bool flash_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    urdos_contact_poll();
    memcpy(out, (const uint8_t *)(PICO2_STORE_BASE + at), len);
    return true;
}

static void program_job(void *param)
{
    const flash_job *job = param;

    flash_range_program(job->offset, job->data, job->len);
}

static void erase_job(void *param)
{
    const flash_job *job = param;

    flash_range_erase(job->offset, job->len);
}

/*
 * The flash can not be read while it is written: the SDK runs the job with the interrupts off.
 * Core 1 never runs here, and without pico_multicore linked the SDK's single-core path does
 * nothing more (pico_flash/flash.c). The power bench's build (bench.c, UX-57) runs core 1 and links
 * pico_multicore: the SDK pauses core 1 for each job (its multicore lockout).
 */
/*
 * A trial start's watchdog (osboot.c) is fed at every operation on the store: the factory reset an update
 * owes wipes the store (383 sectors) before the start can be confirmed, 383 sector erases of 30 ms
 * typical and 240 ms at most each (the board's flash, tSE, in its W25Q32RV datasheet), 11.5 s typical and
 * 92 s at most, against a watchdog of 16 s. Fed per operation, the longest gap is one erase. Expected,
 * not measured. The SDK's watchdog_update() reloads a value only watchdog_enable() of the same image sets
 * (pico-sdk hardware_watchdog/watchdog.c load_value): the boot code armed this watchdog, so here it would
 * load 0 and reset at once. The load is written directly, and only while the watchdog runs.
 */
static void feed(void)
{
#if URDOS_OS_UPDATE
    if ((watchdog_hw->ctrl & WATCHDOG_CTRL_ENABLE_BITS) != 0u) {
        watchdog_hw->load = OSBOOT_TRIAL_WATCHDOG_LOAD;
    }
#endif
}

static bool flash_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    flash_job job = { PICO2_STORE_OFFSET + at, data, len };
    bool ok;

    (void)ctx;
    urdos_contact_poll();
    ok = flash_safe_execute(program_job, &job, 100u) == PICO_OK;
    feed();
    return ok;
}

static bool flash_erase(void *ctx, uint32_t at)
{
    flash_job job = { PICO2_STORE_OFFSET + at, NULL, PICO2_FLASH_SECTOR };
    bool ok;

    (void)ctx;
    urdos_contact_poll();
    ok = flash_safe_execute(erase_job, &job, 100u) == PICO_OK;
    feed();
    return ok;
}

static const urdos_flash g_flash = {
    /* No cipher until the board is sealed. */
    NULL, PICO2_STORE_SIZE, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, flash_read, flash_program, flash_erase, NULL, NULL,
};

/* The life-cycle unit: one sector at PICO2_LC_OFFSET of the flash (board.h). */
static bool lc_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    if (at > PICO2_FLASH_SECTOR || len > PICO2_FLASH_SECTOR - at) {
        return false;
    }
    memcpy(out, (const uint8_t *)(PICO2_FLASH_BASE + PICO2_LC_OFFSET + at), len);
    return true;
}

static bool lc_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    flash_job job = { PICO2_LC_OFFSET + at, data, len };

    (void)ctx;
    if (at % PICO2_FLASH_PAGE != 0u || len != PICO2_FLASH_PAGE || at >= PICO2_FLASH_SECTOR) {
        return false;
    }
    return flash_safe_execute(program_job, &job, 100u) == PICO_OK;
}

static bool lc_erase(void *ctx, uint32_t at)
{
    flash_job job = { PICO2_LC_OFFSET, NULL, PICO2_FLASH_SECTOR };

    (void)ctx;
    if (at != 0u) {
        return false;
    }
    return flash_safe_execute(erase_job, &job, 100u) == PICO_OK;
}

static const urdos_flash g_lc = {
    NULL, PICO2_FLASH_SECTOR, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, lc_read, lc_program, lc_erase, NULL, NULL,
};

/*
 * The card's noise source, the RP2350's TRNG read as raw samples of its ring oscillator (RP2350 datasheet release
 * 9 clause 12.12.4.1: sampled into EHR_DATA with its checks off and its decorrelators bypassed, as the bootrom
 * and the SDK read it), one bit a sample, 192 at a time, the low bit of EHR_DATA[0] first. They go to the entropy
 * source of urdos/entropy.h (NIST SP 800-90B), whose health tests see them before any conditioning (clause 4.3
 * item 6). The sampling period is PICO2_TRNG_SAMPLE_CNT clock cycles (the datasheet's clause 12.12.2: "sample
 * count settings of 20-25" for acceptable results), the chain length 0. Expected, not measured: about 25 cycles a
 * sample, so the 1024 samples of a start-up test in some 30,000 cycles at 150 MHz; the claim of 0.1 bit of
 * min-entropy a sample is a placeholder below anything a ring oscillator sampled that slowly is expected to give,
 * until the assessment of the board's raw data (coverage row A420) fixes it (docs/entropy-source.md).
 */
#define PICO2_TRNG_SAMPLE_CNT 25u
#define PICO2_TRNG_SPINS 100000u

static bool trng_samples(void *context, uint8_t *out, size_t count)
{
    size_t at = 0u;
    bool ok = true;

    (void)context;
    unreset_block_num_wait_blocking(RESET_TRNG);
    trng_hw->trng_config = 0u;
    trng_hw->sample_cnt1 = PICO2_TRNG_SAMPLE_CNT;
    trng_hw->trng_debug_control = TRNG_TRNG_DEBUG_CONTROL_AUTO_CORRELATE_BYPASS_BITS | TRNG_TRNG_DEBUG_CONTROL_TRNG_CRNGT_BYPASS_BITS |
                                  TRNG_TRNG_DEBUG_CONTROL_VNC_BYPASS_BITS;
    trng_hw->rng_icr = TRNG_RNG_ISR_BITS;
    trng_hw->rnd_source_enable = 1u;
    while (ok && at < count) {
        uint32_t spins = 0u;
        unsigned w;

        /*
         * A collection of 192 samples: waited for as the bootrom and the SDK wait ("while (trng_hw->trng_busy)"), bounded,
         * and then TRNG_VALID asked as well (expected set by a whole collection with the checks off; a board run decides):
         * a source that never fills is a source that gave none.
         */
        while (trng_hw->trng_busy != 0u && spins < PICO2_TRNG_SPINS) {
            spins++;
        }
        if (trng_hw->trng_busy != 0u || (trng_hw->trng_valid & TRNG_TRNG_VALID_EHR_VALID_BITS) == 0u) {
            ok = false;
            break;
        }
        /* Reading EHR_DATA[5] last clears them and starts the next collection. */
        for (w = 0u; w < 6u; w++) {
            uint32_t word = trng_hw->ehr_data[w];
            unsigned b;

            for (b = 0u; b < 32u && at < count; b++) {
                out[at++] = (uint8_t)((word >> b) & 1u);
            }
        }
        trng_hw->rng_icr = TRNG_RNG_ISR_BITS;
    }
    trng_hw->rnd_source_enable = 0u;
    return ok;
}

static urdos_entropy g_entropy;
static const urdos_entropy_claim g_entropy_claim = { trng_samples, NULL, 1u, 100u, 40u };
#if URDOS_OS_UPDATE
/* The region of an OS update build (osboot.h). */
static urdos_osu_medium g_osu_medium;
static urdos_osu_place g_osu_place;
static uint8_t g_osu_scratch[URDOS_OSU_SCRATCH];
#endif

/*
 * What a request did, for the display, read after its answer has gone out, so that the display is
 * updated only after the processing of the command or operation is done: the link's power events,
 * and a command with its status word and what the card kept of a secured packet (urdos/ota.h).
 */
#if !URDOS_PICO2_RELEASE
static void note(urdos_display_text *text, const urdos_link_frame *request, const urdos_link_frame *answer)
{
    if (request->type == URDOS_LINK_POWER_ON) {
        urdos_display_text_event(text, "POWER ON");
    } else if (request->type == URDOS_LINK_POWER_OFF) {
        urdos_display_text_event(text, "POWER OFF");
    } else if (request->type == URDOS_LINK_RESET) {
        urdos_display_text_event(text, "RESET");
    } else if (request->type == URDOS_LINK_APDU && answer->type == (URDOS_LINK_APDU | URDOS_LINK_ANSWER) && answer->length >= 2u) {
        urdos_display_ota ota;
        uint16_t sw = (uint16_t)((answer->payload[answer->length - 2u] << 8) | answer->payload[answer->length - 1u]);

        ota.status = g_card.ota.last_status;
        memcpy(ota.tar, g_card.ota.last_tar, sizeof(ota.tar));
        ota.ciphered = g_card.ota.last_ciphered;
        urdos_display_text_command(text, request->payload, request->length, sw, &ota);
    }
}
#endif

/* The display: in every build but the release build, where it is never started. */
static const bool g_display = !URDOS_PICO2_RELEASE;

/* The display's share of a contact session (contact.h): its commands and events, and a page sent while the card waits. */
typedef struct {
    urdos_display_text *text;
    bool *dirty;
    uint8_t *page;
} contact_view;

static void contact_command(void *ctx, const uint8_t *apdu, size_t len, uint16_t sw)
{
    contact_view *v = ctx;
    urdos_display_ota ota;

    if (!urdos_oled_present()) {
        return;
    }
    ota.status = g_card.ota.last_status;
    memcpy(ota.tar, g_card.ota.last_tar, sizeof(ota.tar));
    ota.ciphered = g_card.ota.last_ciphered;
    urdos_display_text_command(v->text, apdu, len, sw, &ota);
    urdos_oled_draw(v->text);
    *v->dirty = true;
    *v->page = 0u;
}

static void contact_event(void *ctx, const char *what)
{
    contact_view *v = ctx;

    if (!urdos_oled_present()) {
        return;
    }
    urdos_display_text_event(v->text, what);
    urdos_oled_draw(v->text);
    *v->dirty = true;
    *v->page = 0u;
}

static void contact_idle(void *ctx)
{
    contact_view *v = ctx;

    if (*v->dirty && (!urdos_oled_send_page(*v->page) || ++*v->page == URDOS_OLED_PAGES)) {
        *v->dirty = false;
        *v->page = 0u;
    }
}

/*
 * A TERMINATED card on the Pico 2 gives no ATR and nothing on it can be talked to. The boot code of an
 * OS update build starts no firmware then (osboot.c); a build without it gets here instead, at its start
 * before the USB device is started, or from the moment a command terminated the card: the wipe has run
 * to its record (urdos_board_silent), the display says why it stopped, as the workstation prints it, and
 * nothing more is read from the USB link or the contacts, so no reset is answered with an ATR.
 */
static void silent(urdos_display_text *text)
{
    if (g_display && (urdos_oled_present() || urdos_oled_start())) {
        urdos_display_text_event(text, "TERMINATED");
        urdos_oled_draw(text);
        for (uint8_t page = 0u; page < URDOS_OLED_PAGES; page++) {
            (void)urdos_oled_send_page(page);
        }
    }
    for (;;) {
        __wfi();
    }
}

/*
 * The board's start (ports/pico2/start.h pico2_start runs these in its order): the
 * contacts armed, an ATR due answered, then the USB device, the store and the platform,
 * the card, the display, and the loopback self-test with USB's VBUS present only.
 */
typedef struct {
    urdos_display_text *text;
    contact_view *view;
    const urdos_contact_hooks *hooks;
    uint16_t logical;
    urdos_platform *platform;
} board_start;

static void start_arm(void *ctx)
{
    board_start *b = ctx;

    urdos_contact_arm(&g_board_features, b->hooks);
}

static void start_poll(void *ctx)
{
    (void)ctx;
    urdos_contact_poll();
}

#if !URDOS_PICO2_RELEASE
/* The link's frames: 98 KB of the objects zero_late clears (main's own, at file scope to be cleared here). */
static urdos_link_rx __uninitialized_ram(g_rx_link);
static urdos_link_frame __uninitialized_ram(g_answer);
static uint8_t __uninitialized_ram(g_octets)[URDOS_LINK_FRAME_MAX];
#endif

/*
 * The zero start of the objects in .uninitialized_data (above g_card), before anything reads them: about
 * 0.26 MB at 150 MHz, expected well under a millisecond (not measured), with the contacts served between the parts.
 */
static void zero_late(void)
{
    memset(&g_card, 0, sizeof(g_card));
    memset(g_map, 0, sizeof(g_map));
    urdos_contact_poll();
    memset(g_platform_table, 0, sizeof(g_platform_table));
    memset(g_profile_table, 0, sizeof(g_profile_table));
    memset(g_install_table, 0, sizeof(g_install_table));
    memset(&g_install, 0, sizeof(g_install));
    urdos_contact_poll();
#if !URDOS_PICO2_RELEASE
    memset(&g_rx_link, 0, sizeof(g_rx_link));
    memset(&g_answer, 0, sizeof(g_answer));
    memset(g_octets, 0, sizeof(g_octets));
    urdos_contact_poll();
#endif
}

static bool start_mount(void *ctx)
{
    board_start *b = ctx;

    zero_late();
#if !URDOS_PICO2_RELEASE
    /* The USB device after the ATR (no wait for a host: PICO_STDIO_USB_CONNECT_WAIT_TIMEOUT_MS is 0). */
    stdio_init_all();
    stdio_set_translate_crlf(&stdio_usb, false);
#endif
    /*
     * The store holds a platform (urdos/platform.h), as urdos-mkimage --flash makes it on the workstation; the card's
     * file system is its enabled profile's, or with none enabled its default file system's (SGP.22 v2.7 clause 3.4.3).
     * A board without a store or a platform has a card without files, which answers every file command '6F 00'.
     */
    bool mount = true;
#if URDOS_OS_UPDATE
    /* The region of an OS update build; the boot code checked this image before it ran (osboot.c). */
    osboot_medium(&g_osu_medium);
    /*
     * The factory reset an update owes, before the store is mounted and the card answers anything; a
     * carry a power cut left behind is wiped. Not done (the flash refused): the store is not mounted,
     * the start is not confirmed, and the watchdog of a trial start resets the board to try again.
     */
    {
        urdos_platform_memory memory = { g_platform_table, PLATFORM_ROOM_MAX, g_bitmap, (uint16_t)sizeof(g_bitmap) };
        urdos_osu_rebuild rebuild = { &g_flash, &g_store, g_map, b->logical, &g_platform, &memory, &g_profile, g_profile_table, LOGICAL_MAX, &g_fs };

        if (!urdos_osu_factory_reset(&g_osu_medium, &rebuild, g_osu_scratch) && urdos_osu_reset_owed(&g_osu_medium)) {
            mount = false;
        }
    }
#endif
    if (mount && urdos_store_mount(&g_store, &g_flash, g_map, b->logical) == URDOS_STORE_OK) {
        const urdos_storage *below = urdos_store_storage(&g_store);
        urdos_platform_memory memory = { g_platform_table, PLATFORM_ROOM_MAX, g_bitmap, (uint16_t)sizeof(g_bitmap) };

        if (urdos_platform_mount(&g_platform, below, below->size / b->logical, &memory) == URDOS_PLATFORM_OK) {
            b->platform = &g_platform;
        }
    }
    return b->platform != NULL;
}

/* The card on what the start mounted: urdos_t0_start powers it on in its first session. */
static void card_setup(urdos_platform *platform, bool terminated)
{
    /* The card mounts its file system on the platform: one that names none leaves a card without files, as a board without a platform is. */
    urdos_card_init(&g_card, &g_board_features, (platform != NULL) ? &g_fs : NULL);
    /* T = 1 offered beside T = 0 on the contacts (board.h PICO2_INTERFACES), in the card's own ATR as in the start's. */
    g_card.interfaces = (uint8_t)(g_card.interfaces | PICO2_INTERFACES);
    if (terminated) {
        (void)urdos_card_set_lifecycle(&g_card, &g_lc, &g_flash);
    }
    g_card.place = (platform != NULL) ? &g_place : NULL;
    urdos_toolkit_applications = board_applications;
#if URDOS_IPAE
    /* The IPAe's ESipa side: ipaeSupported, active for a terminal that declares no IPAd. */
    urdos_ipae_esipa_ops = &urdos_esipa_client;
#endif
#if URDOS_EVERY_OPTION
    urdos_toolkit_applications = every_application;
    urdos_ota_range_receivers = every_range_receiver;
    pico2_give_applications(&g_card);
#endif
    (void)urdos_card_set_platform(&g_card, platform, &g_profile, g_profile_table, LOGICAL_MAX);
    /* The applet runtime, after the platform as on the workstation (its areas are the platform's). */
    if (platform != NULL) {
        applet_rt_give();
    }
    if (!terminated) {
        (void)urdos_card_set_lifecycle(&g_card, &g_lc, &g_flash);
    }
    /* A claim the entropy source refuses leaves it without output: the card answers 6F00 to what needs a draw. */
    (void)urdos_entropy_init(&g_entropy, &g_entropy_claim);
    urdos_card_set_entropy(&g_card, &g_entropy);
#if URDOS_OS_UPDATE
    g_osu_place.medium = &g_osu_medium;
    (void)urdos_osu_attach(&g_card, &g_osu_place);
    /*
     * The card is set up on its store, so this image runs; a trial start is confirmed and
     * its watchdog stopped. A store that owes its reset still is no start to confirm.
     */
    if (!urdos_osu_reset_owed(&g_osu_medium) && urdos_osu_confirm(&g_osu_medium, osboot_running_slot())) {
        watchdog_disable();
    }
#endif
}

static void start_card(void *ctx)
{
    board_start *b = ctx;

    card_setup(b->platform, false);
    if (g_display && urdos_oled_start()) {
        urdos_display_text_event(b->text, (b->platform != NULL) ? "ready, store mounted" : "ready, NO STORE");
        urdos_oled_draw(b->text);
        *b->view->dirty = true;
    }
    /* The ATR went out before the store (start.h): a card whose own ATR says otherwise is shown (register page UD-33). */
    if (!pico2_atr_matches(&g_card, &g_board_features, PICO2_INTERFACES)) {
        contact_event(b->view, "ATR: card differs");
    }
}

static bool start_vbus(void *ctx)
{
    (void)ctx;
    return urdos_contact_vbus();
}

static bool start_rst(void *ctx)
{
    (void)ctx;
    return urdos_contact_rst();
}

static bool start_clock(void *ctx)
{
    (void)ctx;
    return urdos_contact_clock_running();
}

static uint64_t start_now(void *ctx)
{
    (void)ctx;
    return time_us_64();
}

static bool start_atr_sent(void *ctx)
{
    (void)ctx;
    return urdos_contact_atr_sent();
}

#ifndef URDOS_SELFTEST_START
#define URDOS_SELFTEST_START 0
#endif

#if !URDOS_PICO2_RELEASE
/* The self-test's clock (urdos/selftest.h, UX-92): the timer's microseconds since the start. */
static uint64_t board_now_us(void)
{
    return time_us_64();
}
#endif

static void start_selftest(void *ctx)
{
    board_start *b = ctx;
    char line[URDOS_DISPLAY_COLUMNS + 1u];

    /* The character frame proven on the I/O line before any reader (contact.c), the result on the display. */
    (void)urdos_contact_selftest(line, sizeof(line));
    contact_event(b->view, line);
#if URDOS_SELFTEST_START && !URDOS_PICO2_RELEASE
    /*
     * Register page UX-92: with the CMake option URDOS_SELFTEST_START (off by default) the card's known answers
     * run here, under step 5's condition (USB's VBUS, RST low, no clock: no reader waits for the card), timed
     * by the board's clock. The report stays as the last one (the link's SELF_TEST with '01' reads it); the
     * display says the outcome and, at a failure, the first failed test's number. The card starts either way.
     */
    {
        urdos_selftest_report report;
        unsigned failed = URDOS_SELFTEST_COUNT;
        unsigned i;

        if (!urdos_selftest_run(&g_card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &report)) {
            for (i = 0u; i < report.count && failed == URDOS_SELFTEST_COUNT; i++) {
                if (report.result[i] == URDOS_SELFTEST_FAIL) {
                    failed = i;
                }
            }
        }
        if (failed == URDOS_SELFTEST_COUNT) {
            (void)snprintf(line, sizeof(line), "self-test ok %lu ms", (unsigned long)(report.total_micros / 1000u));
        } else {
            (void)snprintf(line, sizeof(line), "self-test FAIL #%u", failed);
        }
        contact_event(b->view, line);
    }
#endif
}

int main(void)
{
    static urdos_display_text text;
    bool dirty = false;
    uint8_t page = 0u;
    contact_view view = { &text, &dirty, &page };
    const urdos_contact_hooks hooks = { contact_command, contact_event, contact_idle, &view };
    board_start b = { &text, &view, &hooks, urdos_store_max_logical_pages(&g_flash), NULL };
    const pico2_start_ops ops = { &b, start_arm, start_poll, start_mount, start_card, start_vbus, start_rst, start_clock, start_selftest, start_now, start_atr_sent };
    /* A TERMINATED card mounts nothing: its store is the wipe's; nor does it start the USB device or arm the contacts. */
    bool terminated = urdos_lc_terminated(&g_lc);

#if !URDOS_PICO2_RELEASE
    urdos_selftest_clock = board_now_us;
#endif
    if (b.logical > LOGICAL_MAX) {
        b.logical = LOGICAL_MAX;
    }
    /* The board's electrical facts in one place, board.h's, which the cross probe reads too (sweep row of TS 102 221 v18.4 clause 6.6). */
    g_board_features = pico2_features(&urdos_build_features);
    urdos_display_text_reset(&text);
    if (terminated) {
#if URDOS_OS_UPDATE
        /*
         * A TERMINATED card is not made again from the carry: its wipe stands,
         * and a carry written before it (the private keys in it) is wiped too.
         */
        osboot_medium(&g_osu_medium);
        (void)urdos_osu_wipe(g_osu_medium.flash, g_osu_medium.carry_at, g_osu_medium.carry_size, g_osu_scratch);
#endif
        zero_late();
        card_setup(NULL, true);
        /* Not silent after all (its wipe not carried to its record): the contacts armed directly, without the board's start sequence, the card's own ATR. */
        if (!urdos_board_silent(&g_card)) {
            urdos_contact_arm(&g_board_features, &hooks);
            urdos_contact_started();
        }
    } else {
        (void)pico2_start(&ops);
        urdos_contact_started();
    }
#if URDOS_BENCH_POWER
    /*
     * After the start: the card is set and, on the reader's supply, its first ATR has gone out from core 0's polls;
     * the attach starts the ADC and DMA and core 1, whose lockout it waits for (bounded at 100 ms), so it does not
     * stand between RST and that ATR. It reads only the latched reset bits and the RAM the start does not clear.
     */
    pico2_bench_attach(&g_card);
#endif
    /*
     * Terminated at the start (the unit's marker) or by a count left at its limit, the wipe carried on: no ATR from here.
     * A count at its limit whose marker a power cut kept from the unit is found only on the store, after the ATR went out
     * before it (register page UD-33): the contacts let go then, and no command is answered.
     */
    if (urdos_board_silent(&g_card)) {
        urdos_contact_quiet();
        silent(&text);
    }
#if !URDOS_PICO2_RELEASE
    urdos_link_rx_reset(&g_rx_link);
#endif
    for (;;) {
#if !URDOS_PICO2_RELEASE
        /* 1 ms at most between looks at the contacts: an ATR is due within 40 000 clock cycles of RST (contact.c). */
        int c = getchar_timeout_us(dirty ? 0u : 1000u);
#endif

        if (urdos_contact_due() || urdos_contact_answered()) {
            urdos_contact_session(&g_card, &hooks);
            /* A command of the session terminated the card: the session ended with RST, and no ATR follows it. */
            if (urdos_board_silent(&g_card)) {
                urdos_contact_quiet();
                silent(&text);
            }
            continue;
        }
        if (urdos_contact_deactivated()) {
            urdos_card_power_off(&g_card);
            contact_event(&view, "POWER OFF (contacts)");
        }
#if URDOS_PICO2_RELEASE
        urdos_contact_wait();
#else
        if (c < 0) {
            /* The display between frames only, one page at a time: the card's work never waits for it. */
            if (dirty && urdos_link_rx_idle(&g_rx_link) && (!urdos_oled_send_page(page) || ++page == URDOS_OLED_PAGES)) {
                dirty = false;
                page = 0u;
            }
            continue;
        }
        if (!urdos_link_rx_octet(&g_rx_link, (uint8_t)c)) {
            continue;
        }
        urdos_link_answer(&g_card, "UrdOS on the Pico 2", &g_rx_link.frame, &g_answer);
        {
            size_t n = urdos_link_encode(&g_answer, g_octets, sizeof(g_octets));

            for (size_t i = 0u; i < n; i++) {
                putchar_raw(g_octets[i]);
            }
            stdio_flush();
        }
        /* A command terminated the card: its answer is out, and the link answers nothing more (a HELLO included). */
        if (urdos_board_silent(&g_card)) {
            urdos_contact_quiet();
            silent(&text);
        }
        /* The answer is out: only now what the request did, into the frame, sent between the next frames. */
        if (urdos_oled_present()) {
            note(&text, &g_rx_link.frame, &g_answer);
            urdos_oled_draw(&text);
            dirty = true;
            page = 0u;
        }
#endif
    }
}
