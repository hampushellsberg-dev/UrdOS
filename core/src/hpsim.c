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
 * UrdOS: the HPSIM of 3GPP TS 31.104 v19.0.0 (urdos/hpsim.h).
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"
#include "urdos/hpsim.h"
#include "urdos/platform.h"
#include "urdos/scp81.h"
#include "urdos/toolkit.h"

const urdos_hpsim_file_row urdos_hpsim_file_rows[URDOS_HPSIM_FILE_COUNT] = {
#define URDOS_HPSIM_FILE_ROW(fid, name, structure, sfi, size, read, update, deactivate, activate) \
    { (fid), (structure), (sfi), (size), (read), (update), (deactivate), (activate) },
    URDOS_HPSIM_FILES(URDOS_HPSIM_FILE_ROW)
#undef URDOS_HPSIM_FILE_ROW
};

bool urdos_hpsim_is(const urdos_fs *fs, urdos_node adf)
{
    return adf != URDOS_NODE_NONE && urdos_naa_of(fs, adf) == URDOS_NAA_HPSIM;
}

unsigned urdos_hpsim_files_check(const urdos_fs *fs, urdos_node adf)
{
    unsigned i;

    for (i = 0u; i < (unsigned)URDOS_HPSIM_FILE_COUNT; i++) {
        const urdos_hpsim_file_row *row = &urdos_hpsim_file_rows[i];
        urdos_node ef = urdos_fs_child(fs, adf, row->fid);
        urdos_file_info info;
        uint8_t sfi;

        if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.kind != row->structure) {
            return i;
        }
        /* Short file identifier (TS 102 221 v18.4 clause 11.1.1.4.8): the FID's five low bits, or the FCP's '88' value. */
        sfi = (info.sfi_mode == URDOS_SFI_FROM_FID) ? (uint8_t)(info.fid & 0x1Fu)
              : (info.sfi_mode == URDOS_SFI_EXPLICIT) ? info.sfi : 0u;
        if (sfi != row->sfi) {
            return i;
        }
        /* EF IMSI "File size: 9 bytes", EF AD "4+X bytes"; EF ARR's records are "X bytes". */
        if (row->structure == URDOS_FILE_EF_TRANSPARENT &&
            (info.size < row->size || (row->fid == 0x6F07u && info.size != row->size))) {
            return i;
        }
        if (row->structure == URDOS_FILE_EF_LINEAR_FIXED && (info.record_count == 0u || info.record_length == 0u)) {
            return i;
        }
    }
    return i;
}

bool urdos_hpsim_context(uint8_t p2)
{
    /* Page 16: '1-------' specific reference data, '-XXXX---' '0000', '-----XXX' the context; "All other codings are RFU". */
    if ((p2 & 0xF8u) != 0x80u) {
        return false;
    }
#define URDOS_HPSIM_CONTEXT_IS(code, name) \
    if ((p2 & 0x07u) == (code)) {          \
        return true;                       \
    }
    URDOS_HPSIM_CONTEXTS(URDOS_HPSIM_CONTEXT_IS)
#undef URDOS_HPSIM_CONTEXT_IS
    return false;
}

bool urdos_hpsim_initialised(const urdos_card *card)
{
    uint8_t ch;

    if (!urdos_card_has_files(card)) {
        return false;
    }
    for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
        const urdos_selection *sel;

        if (!urdos_channel_is_open(card, ch)) {
            continue;
        }
        /*
         * The channel of the last command holds its selection in `sel`; the others wait in `channels`. Clause 5.1.1.2:
         * "If both the application selection and the PIN verification procedures have been performed successfully then
         * the HPSIM session starts. In all other cases the HPSIM session shall not start": PIN1 verified or disabled.
         */
        sel = (ch == card->channel) ? &card->sel : &card->channels[ch];
        if (sel->application_initialized && urdos_hpsim_is(card->fs, sel->adf) && urdos_naa_user_verified(card, sel->adf)) {
            return true;
        }
    }
    return false;
}

/* ---- the registration poll ---- */

bool urdos_hpsim_interval_none(const urdos_card *card, uint8_t domain, uint32_t *seconds)
{
    (void)card;
    (void)domain;
    *seconds = 0u;
    return false;
}

/*
 * The HPSIM's own item on the platform, HPSIM_POLL_INTERVAL ('706C'), four octets big-endian, set in the image
 * (tools/urdos_build, its [hpsim] section). Clause 8.5 leaves the value to the card ("appropriate value"); the
 * item is one for the card, whichever profile holds the HPSIM (the poll's domain is the enabled profile's
 * MNO-SD, URDOS_HPSIM_DOMAIN). An item that is absent, 0, of another length or unread is the default: one
 * registration and no repeat. Not the RAS polling, which is the profile's applet's work, not the OS's.
 */
bool urdos_hpsim_interval_platform(const urdos_card *card, uint8_t domain, uint32_t *seconds)
{
    uint8_t v[4];
    size_t len = 0u;

    *seconds = 0u;
    if (card == NULL || card->platform == NULL || domain != URDOS_HPSIM_DOMAIN ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_HPSIM_POLL_INTERVAL, v, sizeof(v), &len) || len != sizeof(v)) {
        return false;
    }
    *seconds = ((uint32_t)v[0] << 24) | ((uint32_t)v[1] << 16) | ((uint32_t)v[2] << 8) | (uint32_t)v[3];
    return *seconds != 0u;
}

urdos_hpsim_interval_fn *urdos_hpsim_interval = urdos_hpsim_interval_platform;

/*
 * Clause 8.3: "The H(e)NB shall support BIP in UICC client mode, and indicate it in TERMINAL PROFILE": OPEN CHANNEL, CLOSE
 * CHANNEL, RECEIVE DATA and SEND DATA (TS 102 223 v18.3 clause 5.2 byte 12 b1 to b4) and TCP in UICC client mode, remote
 * connection (byte 17 b1), which an Administration Session over HTTP needs (core/src/scp81.c opens TCP).
 */
static bool bip_client_offered(const urdos_card *card)
{
    return urdos_terminal_offers(card, 12u, 1u) && urdos_terminal_offers(card, 12u, 2u) && urdos_terminal_offers(card, 12u, 3u) &&
           urdos_terminal_offers(card, 12u, 4u) && urdos_terminal_offers(card, 17u, 1u);
}

/*
 * The poll: an Administration Session of the profile's MNO-SD as if a triggering message had come (GP
 * Amendment B v1.2 clause 3.7, "an internal event, for example a timer"), its parameters all the domain's
 * stored ones (clause 3.7's completion rules): the message is Table 3-3's '81' with nothing in it.
 */
static void poll(urdos_card *card)
{
    static const uint8_t message[] = { 0x81u, 0x00u };
    urdos_hpsim_poll *p = &card->hpsim;
    urdos_scp81_check check = urdos_scp81_trigger(card, URDOS_HPSIM_DOMAIN, message, (uint16_t)sizeof(message));

    if (check != URDOS_SCP81_TAKEN) {
        /* Nothing to poll with: the parameters do not complete, or a session and a queued trigger are both there. */
        p->refused = (uint8_t)check;
        p->step = URDOS_HPSIM_POLL_OFF;
        return;
    }
    p->polls++;
    p->step = URDOS_HPSIM_POLL_RUNNING;
}

/* TIMER MANAGEMENT for the next poll (clause 8.5), at most 24 hours at a time. */
static void arm(urdos_card *card)
{
    urdos_hpsim_poll *p = &card->hpsim;
    uint32_t now = (p->left > URDOS_HPSIM_TIMER_MOST) ? URDOS_HPSIM_TIMER_MOST : p->left;

    if (now == 0u) {
        p->step = URDOS_HPSIM_POLL_DUE;
        return;
    }
    if (!urdos_cat_timer(card, URDOS_HPSIM_OWNER, 0x00u, URDOS_HPSIM_TIMER, now)) {
        /* Its turn comes with the slot free: the profile offers no TIMER MANAGEMENT (byte 8 b1) or no TIMER EXPIRATION (byte 1 b6). */
        p->step = URDOS_HPSIM_POLL_OFF;
        return;
    }
    p->left -= now;
    p->armed = now;
    p->step = URDOS_HPSIM_POLL_ARMED;
}

static void hpsim_run(urdos_card *card)
{
    urdos_hpsim_poll *p = &card->hpsim;
    uint32_t seconds = 0u;

    switch (p->step) {
    case URDOS_HPSIM_POLL_IDLE:
        /* Clause 8.3: "After HPSIM management procedures", the end of which the H(e)NB tells with STATUS P1 '01'. */
        if (!urdos_hpsim_initialised(card) || !bip_client_offered(card) || urdos_scp81_active(card)) {
            return;
        }
        poll(card);
        return;
    case URDOS_HPSIM_POLL_DUE:
        if (!urdos_scp81_active(card)) {
            poll(card);
        }
        return;
    case URDOS_HPSIM_POLL_RUNNING:
        if (urdos_scp81_active(card)) {
            return;
        }
        /* The session ended, whatever its end: the interval runs from here (a spent retry policy waits for it too). */
        if (!urdos_hpsim_interval(card, URDOS_HPSIM_DOMAIN, &seconds) || seconds == 0u) {
            p->step = URDOS_HPSIM_POLL_OFF;
            return;
        }
        p->left = seconds;
        arm(card);
        return;
    case URDOS_HPSIM_POLL_ARM:
        arm(card);
        return;
    case URDOS_HPSIM_POLL_ARMED:
    case URDOS_HPSIM_POLL_OFF:
    default:
        return;
    }
}

static void hpsim_profile(urdos_card *card)
{
    urdos_hpsim_poll *p = &card->hpsim;

    /*
     * A new CAT session of the terminal: whether it kept the timer the card cannot know, so the timer again, the whole of
     * the part that was running (the card does not know how much of it had passed either: the poll comes late, never
     * early). Starting a timer that runs gives it the new value (TS 102 223 v18.3 clause 6.4.21).
     */
    if (p->step == URDOS_HPSIM_POLL_ARMED) {
        p->left += p->armed;
        p->step = URDOS_HPSIM_POLL_ARM;
    }
}

static void hpsim_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    const urdos_proactive_outcome *o = &card->proactive.outcome;

    (void)response;
    (void)len;
    /* TIMER MANAGEMENT not performed (a result other than '0X', or none): the timer does not run, nor does the poll. */
    if (o->type == URDOS_CAT_TIMER_MANAGEMENT && card->hpsim.step == URDOS_HPSIM_POLL_ARMED &&
        (o->kind != URDOS_OUTCOME_ANSWERED || !o->has_result || o->general >= 0x10u)) {
        card->hpsim.step = URDOS_HPSIM_POLL_OFF;
    }
}

static urdos_sw hpsim_timer(urdos_card *card, uint8_t timer, const uint8_t value[3])
{
    urdos_hpsim_poll *p = &card->hpsim;

    (void)value;
    if (timer == URDOS_HPSIM_TIMER && p->step == URDOS_HPSIM_POLL_ARMED) {
        p->step = (p->left != 0u) ? URDOS_HPSIM_POLL_ARM : URDOS_HPSIM_POLL_DUE;
    }
    return URDOS_SW_OK;
}

const urdos_toolkit_application urdos_hpsim_application = {
    URDOS_HPSIM_OWNER,
    NULL,
    0u,
    (uint8_t)(1u << (URDOS_HPSIM_TIMER - 1u)),
    hpsim_profile,
    hpsim_outcome,
    NULL,
    hpsim_timer,
    hpsim_run,
    NULL,
    NULL,
};

/* ---- Location Information acquisition ---- */

/* Whether `owner` is a toolkit application of the build, whose outcome the runtime has someone to hand to. */
static bool application_of(uint8_t owner)
{
    const urdos_toolkit_application *const *app;

    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        if ((*app)->id == owner) {
            return true;
        }
    }
    return false;
}

bool urdos_hpsim_locate(urdos_card *card, uint8_t owner, uint8_t qualifier)
{
    bool known = false;
    bool offered = false;

#define URDOS_HPSIM_LOCATE(type, code, name, byte, bit, klass, required)         \
    if ((type) == URDOS_CAT_PROVIDE_LOCAL_INFORMATION && qualifier == (code)) { \
        known = true;                                                          \
        offered = urdos_terminal_offers(card, (byte), (bit));                  \
    }
    URDOS_HPSIM_LOCATION(URDOS_HPSIM_LOCATE)
#undef URDOS_HPSIM_LOCATE
    /* Clause 5.3.1: "The HPSIM shall only require location information after HPSIM initialisation procedure". */
    if (!known || !offered || !urdos_hpsim_initialised(card) || !application_of(owner)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_PROVIDE_LOCAL_INFORMATION, qualifier, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

/* TS 102 223 v18.3 clauses 8.58 (Other Address), 8.61 (Access Technology); TS 31.111 v19.4 clause 8.19 (Location Information). */
#define TAG_OTHER_ADDRESS 0x3Eu
#define TAG_ACCESS_TECHNOLOGY 0x3Fu
#define TAG_LOCATION_INFORMATION 0x13u
#define ADDRESS_IPV4 0x21u
#define ADDRESS_IPV6 0x57u

urdos_hpsim_location_result urdos_hpsim_location_read(uint8_t qualifier, const uint8_t *objects, uint16_t len, urdos_hpsim_location *out)
{
    uint16_t at = 0u;
    bool technologies_seen = false;
    urdos_ctlv o;
    urdos_ctlv_status status;

    memset(out, 0, sizeof(*out));
    if (qualifier != 0x12u && qualifier != 0x13u) {
        return URDOS_HPSIM_LOCATION_MALFORMED;
    }
    while ((status = urdos_ctlv_next(objects, len, &at, &o)) == URDOS_CTLV_OK) {
        if (o.three_byte) {
            continue;
        }
        if (qualifier == 0x12u && o.tag == TAG_OTHER_ADDRESS) {
            /* Byte 1 the type of address, then the address: four octets for IPv4, sixteen for IPv6. */
            if (o.len < 1u || (o.value[0] == ADDRESS_IPV4 && o.len != 5u) || (o.value[0] == ADDRESS_IPV6 && o.len != 17u) ||
                (o.value[0] != ADDRESS_IPV4 && o.value[0] != ADDRESS_IPV6)) {
                return URDOS_HPSIM_LOCATION_MALFORMED;
            }
            if (out->address_count == URDOS_HPSIM_ADDRESSES_MAX) {
                return URDOS_HPSIM_LOCATION_TOO_MANY;
            }
            out->address_type[out->address_count] = o.value[0];
            out->address[out->address_count] = &o.value[1];
            out->address_len[out->address_count] = (uint8_t)(o.len - 1u);
            out->address_count++;
        } else if (qualifier == 0x13u && o.tag == TAG_ACCESS_TECHNOLOGY) {
            /* One object listing the technologies, before the location objects. */
            if (technologies_seen || out->cell_count != 0u || o.len == 0u) {
                return URDOS_HPSIM_LOCATION_MALFORMED;
            }
            technologies_seen = true;
            out->technologies = o.value;
            out->technology_count = (o.len > 255u) ? 255u : (uint8_t)o.len;
        } else if (qualifier == 0x13u && o.tag == TAG_LOCATION_INFORMATION) {
            /* "one location information data object for each current access technology in the same sequence" */
            if (!technologies_seen) {
                return URDOS_HPSIM_LOCATION_MALFORMED;
            }
            if (out->cell_count >= out->technology_count || out->cell_count == URDOS_HPSIM_CELLS_MAX) {
                return URDOS_HPSIM_LOCATION_TOO_MANY;
            }
            out->cell[out->cell_count] = o.value;
            out->cell_len[out->cell_count] = (o.len > 255u) ? 255u : (uint8_t)o.len;
            out->cell_count++;
        }
    }
    if (status != URDOS_CTLV_END) {
        return URDOS_HPSIM_LOCATION_MALFORMED;
    }
    if ((qualifier == 0x13u && !technologies_seen) || (qualifier == 0x12u && out->address_count == 0u)) {
        return URDOS_HPSIM_LOCATION_NONE;
    }
    return URDOS_HPSIM_LOCATION_READ;
}
