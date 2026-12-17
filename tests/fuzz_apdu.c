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
 * UrdOS: a fuzz target for the command layer and the file commands (rule 6).
 *
 * An input is a script for the card on the reference image: a length byte and that many bytes
 * are one command APDU; a length byte of 'FF' is a control, chosen by the next byte: odd, a warm
 * reset; even with b2 clear, a power cycle; even with b2 set, a proactive command put in the
 * card's slot as one of its toolkit applications would issue it (b3 and b4 choose which), so that
 * FETCH and TERMINAL RESPONSE reach their code although no application of this build issues one.
 * After every command the card has to hold: an answer of two to 258 bytes, a status word its
 * command may return (Table 10.16), a selection that is still a place in the file tree, and a
 * proactive session in one of its states, announced by '91 XX' only while a command waits.
 *
 * Built with -DURDOS_LIBFUZZER and a fuzzing engine, LLVMFuzzerTestOneInput is the entry.
 * Built without, main() feeds it scripts from a fixed-seed generator: commands of the kinds the
 * card knows with parameters at and around their edges, mixed with noise. tools/check.sh runs
 * that under the sanitizers.
 *
 * urdos-fuzz COUNT [--range FROM TO] [--list] [FILE...]: the run of COUNT scripts, of which only the scripts FROM to TO - 1
 * are played, with the RFM sessions of the same numbers and the eUICC scripts of the numbers e with 16 e in that range.
 * The scripts before FROM are made and not played, so that a part plays the very scripts a whole run plays there; FROM
 * and TO are multiples of 16 (TO may be COUNT), so that a part starts where the whole run takes a new card for its RFM
 * sessions. The meson tests run the 20000 scripts as four such parts side by side. --list plays nothing and prints one
 * line per script, session and eUICC script of the range with a digest of what would be played; tests/test_fuzz_parts.py
 * holds the parts' lines to the whole run's.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/aka.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/ota.h"
#include "urdos/random.h"
#include "echo.h"
#include "store_cipher.h"
#include "support.h"
#include "urdos/usat_machine.h"
#include "urdos/scws.h"
#include "urdos/ecat.h"
#include "urdos/rfm.h"
#include "urdos/platform.h"
#include "urdos/lsi.h"
#include "urdos/mep.h"

int urdos_test_failures;
int urdos_test_checks;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* What the scripts reached, so that a generator that has gone blind shows. */
static uint8_t seen[65536];
/* The terminal declared the extended logical channels in this card session (TERMINAL CAPABILITY, tag '81'). */
static bool extended_seen;
static unsigned long with_data;
static unsigned long commands_run;
/* What the run reached of the channels: commands a channel other than the basic one took, the most open at once, refusals of clause 8.8. */
static unsigned long on_other_channels;
static unsigned most_open;
static unsigned long extended_open;
static unsigned long held_elsewhere;
/* Scripts on an image with Milenage and with Tuak, and how often their algorithm judged a token ('98 62', or an answer with data). */
static unsigned long on_milenage;
static unsigned long on_tuak;
static unsigned long judged_milenage;
static unsigned long judged_tuak;
/* The image the script being played runs on: 0, TEST_IMAGE_MILENAGE, TEST_IMAGE_TUAK, TEST_IMAGE_SUCI or TEST_IMAGE_BERTLV. */
static unsigned played_image;
/* CREATE FILE, DELETE FILE and RESIZE FILE answered '90 00'. */
static unsigned long admin_done[3];
/* A command that can free a node, or a power cycle, came since the invariant last read the tables. */
static bool walk_tables = true;
/*
 * Scripts on an image whose USIM computes its concealed identity, the identities it gave by
 * protection scheme (null, profile A, profile B), and the ephemeral public keys of the script
 * being played: none of them may come twice.
 */
static unsigned long on_suci;
static unsigned long identities[3];
/* Scripts on the image with BER-TLV EFs, and the data oriented commands it answered without an error. */
static unsigned long on_bertlv;
static unsigned long retrieved;
static unsigned long set_data;
/* Tag pointers held to their invariant after a command, open channels counted once each. */
static unsigned long pointers_seen;
#define EPHEMERAL_KEPT 512u
static uint8_t ephemeral[EPHEMERAL_KEPT][32];
static unsigned ephemeral_count;
/* What a generator alone holds of the crypto arena, as the first one of the run showed it. */
static size_t generator_share;
/* The proactive session: commands put in the slot, answers that announced one, fetches that took one, responses read and refused. */
static unsigned long proactive_seeded;
static unsigned long proactive_announced;
static unsigned long proactive_fetched;
static unsigned long proactive_answered;
static unsigned long proactive_refused;
/* Challenges the card gave, and the seed as it was when the script's card started. */
static unsigned long challenges;
static unsigned long on_ciphered_store;
static uint8_t seed_at_session[URDOS_RANDOM_SEED_LEN];
/* The eUICC scripts: the image they force, the switches of the enabled profile they reached, the refusals they met. */
static unsigned forced_image;
/* The profile's security domains: commands that left one selected, and INITIALIZE UPDATEs that began a session. */
static unsigned long domain_selected;
static unsigned long domain_initiated;
/* The eUICC pass keeps every answer of a play, so that a mismatch between the two geometries names its command. */
#define KEPT_ANSWERS 2048u
typedef struct {
    size_t at;
    size_t len;
    uint8_t out[URDOS_RESPONSE_MAX + 2u];
    size_t out_len;
    uint32_t state; /* a digest of what the card is after the command: channels, applications, the open slot, marks, an intent */
} kept_answer;
static bool keep_answers;
static kept_answer kept[2][KEPT_ANSWERS];
static unsigned kept_count[2];
static unsigned kept_side;
static unsigned long euicc_scripts;
static unsigned long euicc_switches;
static unsigned long euicc_deleted;
static unsigned long euicc_answered;
static unsigned long euicc_refreshes;
static uint16_t euicc_slot_before;
/*
 * In a build with the option mep, one script for each thirty-two on a card of two eSIM Ports, MEP-B
 * agreed, both slice geometries answering alike: the second LSE, the base over the two, and the port
 * the script's commands go to (a marker '0xFE <port>' in the script). Their invariants are each port's.
 */
#if URDOS_MEP_ENABLED_MAX > 1u
#define MEP_TABLE 64u
static urdos_card mep_card1;
static urdos_fs mep_fs1;
static urdos_profile mep_profile1;
static uint16_t mep_table1[MEP_TABLE];
static urdos_lsi mep_base;
#endif
static bool mep_play;
static uint8_t mep_port_now;
static unsigned long mep_scripts;
static unsigned long mep_on_port1;
static unsigned long mep_two_enabled;

/* What a channel has selected: the card keeps the selection of the channel of the last command apart. */
static const urdos_selection *selection_of(uint8_t channel)
{
    return (channel == card.channel) ? &card.sel : &card.channels[channel];
}

static bool is_open(uint8_t channel)
{
    return (card.channels_open & ((uint32_t)1u << channel)) != 0u;
}

/* The node a channel holds when it has `node` selected: a linked file is its content. */
static urdos_node held(urdos_node node)
{
    urdos_file_info info;

    if (node == URDOS_NODE_NONE || !urdos_fs_info(&ref_fs, node, &info)) {
        return URDOS_NODE_NONE;
    }
    return ((info.flags & URDOS_FILE_LINK) != 0u) ? info.link : node;
}

static bool not_shareable(urdos_node node)
{
    urdos_file_info info;

    return node != URDOS_NODE_NONE && urdos_fs_info(&ref_fs, node, &info) && (info.flags & URDOS_FILE_SHAREABLE) == 0u;
}

static void channel_invariants(uint8_t channel)
{
    const urdos_selection *sel = selection_of(channel);
    urdos_file_info info;

    if (!urdos_fs_info(&ref_fs, sel->df, &info) || !urdos_fs_is_directory(info.kind)) {
        urdos_test_failures++;
        printf("FAILED invariant: the current directory of channel %u is no directory\n", channel);
    }
    if (sel->ef != URDOS_NODE_NONE) {
        if (!urdos_fs_info(&ref_fs, sel->ef, &info) || !urdos_fs_is_ef(info.kind) || info.parent != sel->df) {
            urdos_test_failures++;
            printf("FAILED invariant: the current EF of channel %u is no EF of its current directory\n", channel);
        } else if ((info.kind == URDOS_FILE_EF_TRANSPARENT && sel->record != 0u) || sel->record > info.record_count) {
            urdos_test_failures++;
            printf("FAILED invariant: the record pointer of channel %u is outside its current EF\n", channel);
        }
    } else if (sel->record != 0u) {
        urdos_test_failures++;
        printf("FAILED invariant: a record pointer without a current EF on channel %u\n", channel);
    }
    if (sel->adf != URDOS_NODE_NONE && (!urdos_fs_info(&ref_fs, sel->adf, &info) || info.kind != URDOS_FILE_ADF)) {
        urdos_test_failures++;
        printf("FAILED invariant: the active application of channel %u is no ADF\n", channel);
    }
    /* The tag pointer (TS 102 221 v18.4 clause 11.3.0): inside its object, and nothing but zeros when it points nowhere. */
    {
        const urdos_tag_pointer *tp = &sel->tag;

        if (tp->mode == URDOS_TAG_NONE) {
            if (tp->tag != 0u || tp->total != 0u || tp->done != 0u || tp->previous != 0u || tp->previous_len != 0u || tp->flags != 0u) {
                urdos_test_failures++;
                printf("FAILED invariant: the tag pointer of channel %u points nowhere and keeps a place\n", channel);
            }
        } else if (tp->done > tp->total || tp->previous > tp->total || tp->previous_len > tp->total - tp->previous) {
            urdos_test_failures++;
            printf("FAILED invariant: the tag pointer of channel %u is outside its object\n", channel);
        } else {
            pointers_seen++;
        }
    }
}

/*
 * The bodies of the BER-TLV EFs: they read, no tag is there twice, and a transfer of an open
 * channel that is not yet over has its one entry in the file of its current EF (urdos/bertlv.h).
 */
static void bertlv_invariants(void)
{
    const urdos_node files[3] = { tree.ber_tlv, tree.ber_tlv_info, tree.ber_tlv_admin };
    size_t f;

    for (f = 0u; f < 3u; f++) {
        uint8_t tags[512];
        urdos_file_info info;
        uint32_t used = 0u;
        size_t got = 0u;
        size_t total = 0u;
        size_t i;
        uint8_t n;

        if (files[f] == URDOS_NODE_NONE || !urdos_fs_info(&ref_fs, files[f], &info)) {
            continue;
        }
        if (urdos_bertlv_usage(&ref_fs, files[f], urdos_bertlv_writers(&card, files[f], true), &used, NULL) != URDOS_BERTLV_OK ||
            used > info.size || urdos_bertlv_tags(&ref_fs, files[f], 0u, tags, sizeof(tags), &got, &total) != URDOS_BERTLV_OK) {
            urdos_test_failures++;
            printf("FAILED invariant: the body of BER-TLV EF %04X does not read\n", info.fid);
            continue;
        }
        for (i = 0u; i < got;) {
            uint32_t tag;
            size_t len = urdos_bertlv_tag_parse(&tags[i], got - i, &tag);
            size_t j;

            if (len == 0u) {
                break;
            }
            for (j = i + len; j < got;) {
                uint32_t other;
                size_t other_len = urdos_bertlv_tag_parse(&tags[j], got - j, &other);

                if (other_len == 0u) {
                    break;
                }
                if (other == tag) {
                    urdos_test_failures++;
                    printf("FAILED invariant: tag %X twice in BER-TLV EF %04X\n", (unsigned)tag, info.fid);
                }
                j += other_len;
            }
            i += len;
        }
        for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
            const urdos_selection *sel = selection_of(n);
            urdos_bertlv_entry entry;

            if (!is_open(n) || sel->tag.mode != URDOS_TAG_SET || sel->tag.done >= sel->tag.total || sel->ef != files[f]) {
                continue;
            }
            if (urdos_bertlv_find_pending(&ref_fs, files[f], n, &entry) != URDOS_BERTLV_OK || entry.value != sel->tag.total) {
                urdos_test_failures++;
                printf("FAILED invariant: the transfer of channel %u has no entry of its own in BER-TLV EF %04X\n", n, info.fid);
            }
        }
    }
}

/* PoRs owed over more than one SM: counted when one starts to wait, and when its last SM has gone out. */
static unsigned long ota_por_concatenated;
static unsigned long ota_por_concatenated_out;
static bool ota_por_concatenated_before;

static bool all_zero(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        if (b[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool selection_sound(const urdos_selection *sel);
static bool selection_sound_in(const urdos_fs *fs, const urdos_selection *sel);

/*
 * On a platform: one profile enabled at most on each eSIM Port, each on a port of the build; on a card of one port, one in
 * all (MEP).
 */
static void enabled_per_port(const urdos_platform *platform)
{
    unsigned on_port[URDOS_MEP_PORTS_MAX] = { 0u };
    unsigned count = 0u;
    uint16_t i;

    for (i = 0u; i < platform->shape.slots; i++) {
        uint8_t state = 0u;
        uint16_t room = 0u;
        uint8_t port = 0u;

        if (urdos_platform_profile_info(platform, i, &state, &room) && state == URDOS_PROFILE_ENABLED) {
            count++;
            if (!urdos_platform_profile_port(platform, i, &port) || port >= URDOS_MEP_ENABLED_MAX || (!mep_play && port != 0u)) {
                urdos_test_failures++;
                printf("FAILED invariant: slot %u enabled on eSIM Port %u\n", (unsigned)i, (unsigned)port);
            } else if (++on_port[port] > 1u) {
                urdos_test_failures++;
                printf("FAILED invariant: %u profiles enabled at once on eSIM Port %u\n", on_port[port], (unsigned)port);
            }
        }
    }
    mep_two_enabled += mep_play && count > 1u;
}

/*
 * On a platform: one profile enabled at most; the card's file system is the one of the slot the registry names
 * and is mounted on that slot's slice; every open channel's selection resolves in it.
 */
static void euicc_invariants(void)
{
    urdos_platform *platform = card.platform;
    uint16_t slot = 0u;
    bool enabled = false;
    uint8_t ch;

    if (platform == NULL) {
        return;
    }
    enabled_per_port(platform);
    /* No input may cause a counted countermeasure fault, or the card's self-destruct is a remote kill switch. */
    {
        uint16_t faults = 0u;

        if (urdos_card_terminated(&card) || (urdos_applet_rt_fault_count(platform, &faults, NULL) && faults != 0u)) {
            urdos_test_failures++;
            printf("FAILED invariant: an input caused a counted countermeasure fault (%u), or the card terminated\n", (unsigned)faults);
            return;
        }
    }
    if (!urdos_platform_current(platform, &slot, &enabled) || card.profile == NULL || !card.profile->open || card.profile->slot != slot ||
        card.profile->fs != card.fs) {
        urdos_test_failures++;
        printf("FAILED invariant: the card's file system is not the one of the slot the registry names (%u)\n", (unsigned)slot);
        return;
    }
    if (slot != euicc_slot_before) {
        euicc_switches++;
        euicc_slot_before = slot;
    }
    for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
        const urdos_selection *sel = (ch == card.channel) ? &card.sel : &card.channels[ch];

        if ((card.channels_open & (1u << ch)) != 0u && !selection_sound(sel)) {
            urdos_test_failures++;
            printf("FAILED invariant: channel %u's selection is not in the card's file system\n", (unsigned)ch);
        }
    }
}

static void invariants(void)
{
    uint8_t a;
    uint8_t b;
    const urdos_echo_state *echo = urdos_echo_now();

    /* The echo keeps inside its own counts, whatever the terminal said (ports/host/echo.h). */
    if (echo->received > URDOS_ECHO_LEN || echo->reads > URDOS_ECHO_READS || echo->channel > 7u || echo->step > URDOS_ECHO_DONE
        || echo->verdict > URDOS_ECHO_CANNOT) {
        urdos_test_failures++;
        printf("FAILED invariant: the echo is out of its counts (step %u, %u bytes, %u reads, channel %u)\n", (unsigned)echo->step,
               (unsigned)echo->received, (unsigned)echo->reads, (unsigned)echo->channel);
    }

    if (!card.powered) {
        return;
    }
    /*
     * The SCP03 sessions (core/src/domain.c): each on an open channel where its domain is selected, never two on one
     * channel or of one domain, and none outside a profile with domains.
     */
    for (a = 0u; a < URDOS_DOMAIN_SESSIONS; a++) {
        const urdos_domain_session *s = &card.sessions[a];
        const urdos_selection *sel;

        if (!s->used) {
            continue;
        }
        sel = (s->channel == card.channel) ? &card.sel : &card.channels[s->channel % URDOS_CHANNELS_MAX];
        if (s->channel >= URDOS_CHANNELS_MAX || !urdos_channel_is_open(&card, s->channel) || sel->application != URDOS_APPLICATION_SD ||
            sel->domain != s->domain || s->scp.state == URDOS_SCP03_NONE) {
            urdos_test_failures++;
            printf("FAILED invariant: an SCP03 session on channel %u of domain %u in state %u, where the channel has %u/%u\n",
                   (unsigned)s->channel, (unsigned)s->domain, (unsigned)s->scp.state, (unsigned)sel->application, (unsigned)sel->domain);
        }
        for (b = (uint8_t)(a + 1u); b < URDOS_DOMAIN_SESSIONS; b++) {
            if (card.sessions[b].used && (card.sessions[b].channel == s->channel || card.sessions[b].domain == s->domain)) {
                urdos_test_failures++;
                printf("FAILED invariant: two SCP03 sessions on channel %u or of domain %u\n", (unsigned)s->channel, (unsigned)s->domain);
            }
        }
    }
    euicc_invariants();
    /* What follows is held to the image's profile: on a platform, while that profile (slot 0) is the card's. */
    if (card.platform != NULL && (card.profile == NULL || card.profile->slot != 0u || card.profile->fs != card.fs)) {
        return;
    }
    bertlv_invariants();
    /*
     * The slot of a concatenated message within its bounds, and nothing of a message left once it is empty (choices 218,
     * 223): every command has held or been taken back by the time this runs.
     */
    if (card.ota.cat_max > (URDOS_OTA_CB_PAGES_MAX > URDOS_OTA_SEGMENTS_MAX ? URDOS_OTA_CB_PAGES_MAX : URDOS_OTA_SEGMENTS_MAX)
        || (card.ota.cat_max == 0u && (card.ota.cat_mask != 0u || card.ota.cat_dirty))
        || (card.ota.cat_max != 0u && (card.ota.cat_mask & (uint16_t)~((1u << card.ota.cat_max) - 1u)) != 0u)) {
        urdos_test_failures++;
        printf("FAILED invariant: the slot of a concatenated message holds %u of mask %02X, dirty %u\n", card.ota.cat_max,
               card.ota.cat_mask, (unsigned)card.ota.cat_dirty);
    }
    /*
     * A PoR by SMS-SUBMIT within its bounds while it is owed, and no octet of it, nor of a receiver's answer, once it is
     * not (choices 221 and 225).
     */
    if (card.ota.submit_owed
        && (card.ota.submit_segments == 0u || card.ota.submit_segments > URDOS_OTA_POR_SEGMENTS_MAX
            || card.ota.submit_next >= card.ota.submit_segments || card.ota.submit_len > URDOS_OTA_RESPONSE_MAX
            || (card.ota.submit_segments == 1u) != (card.ota.submit_len <= URDOS_OTA_SM_MAX))) {
        urdos_test_failures++;
        printf("FAILED invariant: a PoR of %u octets owed over %u SMs, the next %u\n", card.ota.submit_len, card.ota.submit_segments,
               card.ota.submit_next);
    }
    if (card.ota.submit_owed && card.ota.submit_segments > 1u && !ota_por_concatenated_before) {
        ota_por_concatenated++;
    }
    /* Each SM after the first goes out only once the one before it has been fetched and answered. */
    if (!card.ota.submit_owed && ota_por_concatenated_before && card.ota.submit_next >= card.ota.submit_segments) {
        ota_por_concatenated_out++;
    }
    ota_por_concatenated_before = card.ota.submit_owed && card.ota.submit_segments > 1u;
    if ((!card.ota.submit_owed && !all_zero(card.ota_octets.response, sizeof(card.ota_octets.response)))
        || !all_zero(card.ota_octets.answer, sizeof(card.ota_octets.answer))) {
        urdos_test_failures++;
        printf("FAILED invariant: octets of a Response Packet or an answer left (PoR owed %u)\n", (unsigned)card.ota.submit_owed);
    }
    /*
     * No selection and no last application names a node a deletion freed (choices 228 and 231). Read only when a node
     * can have been freed since the last time: after DELETE FILE (whatever it answered: one refused at the storage is undone),
     * a power cycle, a reset or a new image; CREATE and RESIZE FILE free none. After every command it cost a quarter of
     * the target's time. The scripts' secured packets reach this target's own receiver
     * (fuzz_receivers), which deletes nothing; Remote File Management runs in rfm_session, apart.
     */
    if (walk_tables) {
        urdos_file_info info;
        urdos_node held[3u * (URDOS_CHANNELS_MAX + 1u) + 1u];
        unsigned count = 0u;
        unsigned i;

        for (i = 0u; i <= URDOS_CHANNELS_MAX; i++) {
            const urdos_selection *sel = (i == URDOS_CHANNELS_MAX) ? &card.sel : &card.channels[i];

            if (i < URDOS_CHANNELS_MAX && (i == card.channel || !is_open((uint8_t)i))) {
                continue;
            }
            held[count++] = sel->df;
            held[count++] = sel->ef;
            held[count++] = sel->adf;
        }
        held[count++] = urdos_fs_last_application(&ref_fs);
        for (i = 0u; i < count; i++) {
            if (held[i] != URDOS_NODE_NONE && !urdos_fs_info(&ref_fs, held[i], &info)) {
                urdos_test_failures++;
                printf("FAILED invariant: a selection names node %u, which holds no file\n", (unsigned)held[i]);
                break;
            }
        }
        /* Nor a file's parent or link, a PIN's directory, an object's owner, nor what a mapping takes its key from. */
        for (i = 0u; i < ref_fs.node_count; i++) {
            if (urdos_fs_info(&ref_fs, (urdos_node)i, &info) && i != 0u &&
                (!urdos_fs_info(&ref_fs, info.parent, &(urdos_file_info){ 0 }) ||
                 (info.link != URDOS_NODE_NONE && !urdos_fs_info(&ref_fs, info.link, &(urdos_file_info){ 0 })))) {
                urdos_test_failures++;
                printf("FAILED invariant: file %u names a parent or a link that holds no file\n", i);
                break;
            }
        }
        for (i = 0u; i < ref_fs.pin_count; i++) {
            urdos_pin_info pin;

            if (urdos_fs_pin_info(&ref_fs, (urdos_pin)i, &pin) && !urdos_fs_info(&ref_fs, pin.context, &info)) {
                urdos_test_failures++;
                printf("FAILED invariant: PIN %u belongs to a directory that holds no file\n", i);
                break;
            }
        }
        for (i = 0u; i < ref_fs.object_count; i++) {
            urdos_object_info object;

            if (urdos_fs_object_info(&ref_fs, (urdos_object)i, &object) && !urdos_fs_info(&ref_fs, object.owner, &info)) {
                urdos_test_failures++;
                printf("FAILED invariant: object %u belongs to a file that is not there\n", i);
                break;
            }
            if (urdos_fs_object_info(&ref_fs, (urdos_object)i, &object) && object.kind == URDOS_OBJECT_AKA &&
                object.variant == URDOS_AKA_MAPPED) {
                urdos_aka_binding binding;

                /* A mapping resolves to the parameters of a file that is there (no image of this target has one yet). */
                if (!urdos_aka_resolve(&ref_fs, object.owner, &binding) || !urdos_fs_object_info(&ref_fs, binding.key, &object) ||
                    !urdos_fs_info(&ref_fs, object.owner, &info)) {
                    urdos_test_failures++;
                    printf("FAILED invariant: the mapping of object %u leads to no parameters\n", i);
                    break;
                }
            }
        }
        walk_tables = false;
    }
    /* The basic channel is always open, and no channel the card does not have. */
    if (!is_open(0u) || (card.channels_open >> URDOS_CHANNELS_MAX) != 0u || card.channel >= URDOS_CHANNELS_MAX) {
        urdos_test_failures++;
        printf("FAILED invariant: the set of open channels is %08lX, the last command was on %u\n", (unsigned long)card.channels_open, card.channel);
        return;
    }
    /* Channels 4 to 19 are opened only for a terminal that said it has their class bytes. */
    if ((card.channels_open >> 4) != 0u && !extended_seen) {
        urdos_test_failures++;
        printf("FAILED invariant: an extended channel is open and the terminal never declared them\n");
    }
    for (a = 0u; a < URDOS_CHANNELS_MAX; a++) {
        const urdos_selection *one;
        urdos_node mine[3];
        unsigned k;

        if (!is_open(a)) {
            continue;
        }
        channel_invariants(a);
        /* Clause 8.8: a file that is not shareable is the current file of one channel at most. */
        one = selection_of(a);
        mine[0] = held(one->df);
        mine[1] = one->adf;
        mine[2] = held(one->ef);
        for (b = (uint8_t)(a + 1u); b < URDOS_CHANNELS_MAX; b++) {
            const urdos_selection *two;

            if (!is_open(b)) {
                continue;
            }
            two = selection_of(b);
            for (k = 0u; k < 3u; k++) {
                if (not_shareable(mine[k]) && (held(two->df) == mine[k] || two->adf == mine[k] || held(two->ef) == mine[k])) {
                    urdos_test_failures++;
                    printf("FAILED invariant: channels %u and %u both hold node %u, which is not shareable\n", a, b, (unsigned)mine[k]);
                }
            }
        }
    }
    {
        const urdos_proactive *p = &card.proactive;

        if (p->state > URDOS_PROACTIVE_FETCHED || p->waited >= URDOS_PROACTIVE_PATIENCE || p->outcome.kind > URDOS_OUTCOME_UNANSWERED
            || (p->state == URDOS_PROACTIVE_IDLE && p->len != 0u)
            || (p->state != URDOS_PROACTIVE_IDLE && (p->len < 2u || p->command[0] != 0xD0u || !card.terminal.profile_received))) {
            urdos_test_failures++;
            printf("FAILED invariant: a proactive session in state %u with a command of %u bytes\n", p->state, p->len);
        }
    }
    if (card.pending_len != 0u && !is_open(card.pending_channel) && card.pending_channel != card.channel) {
        urdos_test_failures++;
        printf("FAILED invariant: response data waits for a channel that is not there\n");
    }
    if (card.pending_off > card.pending_len || card.pending_len > URDOS_RESPONSE_MAX) {
        urdos_test_failures++;
        printf("FAILED invariant: the pending response is out of its buffer\n");
    }
    /*
     * No command writes an authentication key or the operator's value beside it: both applications
     * hold what the image was built with (K, and with Milenage OPc after it, with Tuak TOPc from byte 32).
     */
    {
        const char *const keys[] = { (played_image == TEST_IMAGE_MILENAGE) ? TEST_MILENAGE_K TEST_MILENAGE_OPC
                                     : (played_image == TEST_IMAGE_TUAK) ? TEST_TUAK_K "00000000000000000000000000000000" TEST_TUAK_TOPC
                                     : TEST_USIM_KEY,
                                     TEST_ISIM_KEY };
        const urdos_node owners[] = { tree.usim, tree.isim };
        uint8_t stored[64];
        uint8_t made[64];
        unsigned k;

        for (k = 0u; k < 2u; k++) {
            urdos_object object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, owners[k]);
            size_t len = hex_bytes(keys[k], made, sizeof(made));

            if (object == URDOS_OBJECT_NONE || len < URDOS_AKA_KEY_LEN || !urdos_fs_object_read(&ref_fs, object, stored, (uint16_t)len) ||
                memcmp(stored, made, len) != 0) {
                urdos_test_failures++;
                printf("FAILED invariant: the authentication key of application %u is not the one the image was built with (image %04X, %s)\n", k, played_image, (object == URDOS_OBJECT_NONE) ? "no object" : "another value");
            }
        }
    }
    /*
     * Random numbers: a generator that is instantiated has replaced the seed it came from, and
     * one that is not has left it alone (this card has no source of noise, so nothing else tells
     * two card sessions apart).
     */
    {
        uint8_t stored[URDOS_RANDOM_SEED_LEN];

        if (!test_stored_seed(stored)) {
            urdos_test_failures++;
            printf("FAILED invariant: the card's seed is gone\n");
        } else if (card.random.seeded && memcmp(stored, seed_at_session, sizeof(stored)) == 0) {
            urdos_test_failures++;
            printf("FAILED invariant: random numbers were made and the seed they came from is still on the storage\n");
        } else if (!card.random.seeded) {
            memcpy(seed_at_session, stored, sizeof(stored));
        }
    }
    /*
     * The crypto arena: what a command took of it for a curve is given back by the time it has
     * answered. A generator's share is all that stays, and nothing without one.
     */
    if (urdos_crypto_arena_bounded()) {
        size_t used = urdos_crypto_arena_used();
        /* With two eSIM Ports each LSE draws from a generator of its own in the one arena. */
        size_t live = card.random.seeded ? 1u : 0u;

#if URDOS_MEP_ENABLED_MAX > 1u
        live += (mep_play && mep_card1.random.seeded) ? 1u : 0u;
#endif
        if (live == 1u && generator_share == 0u) {
            generator_share = used;
        }
        if ((live < 2u || generator_share != 0u) && used != live * generator_share) {
            urdos_test_failures++;
            printf("FAILED invariant: %zu bytes of the crypto arena are in use after a command, with %zu generators\n", used, live);
        }
    }
    /* What the terminal declared stays inside the fields it is kept in. */
    if (card.terminal.profile_len > URDOS_TERMINAL_PROFILE_MAX || card.terminal.sgp22_len > URDOS_EUICC_CAPABILITY_MAX ||
        card.terminal.sgp32_len > URDOS_EUICC_CAPABILITY_MAX || (card.terminal.profile_len != 0u && !card.terminal.profile_received)) {
        urdos_test_failures++;
        printf("FAILED invariant: the terminal's declaration is out of its fields\n");
    }
    /* No PIN has more attempts than its limit, and one that is verified has attempts left. */
    {
        urdos_pin_info pin;
        urdos_pin index;

        for (index = 0u; index < ref_fs.pin_count; index++) {
            if (!urdos_fs_pin_info(&ref_fs, index, &pin) || pin.tries_left > pin.tries_max || pin.tries_max == 0u) {
                urdos_test_failures++;
                printf("FAILED invariant: PIN entry %u is out of its limits\n", (unsigned)index);
            } else if (urdos_pin_is_verified(&card, index) && (pin.tries_left == 0u || pin.kind != URDOS_SECRET_PIN)) {
                urdos_test_failures++;
                printf("FAILED invariant: PIN entry %u is verified and blocked, or is no PIN\n", (unsigned)index);
            }
        }
    }
}

/* One script against a card on the given storage; a checksum over every answer it gave. */
/*
 * A toolkit application for the scripts, so that the runtime's envelopes and turns are reached too: it
 * asks for the three events of Table 30, owns timers 1 and 2, answers an event or a timer '93 00' now
 * and then, and issues one of the runtime's commands at some of its turns. Its state is the script's:
 * play() clears it, so that the card on a buffer and on the store answer one script alike.
 */
static struct {
    unsigned turns;
    unsigned envelopes;
    unsigned long reached_events;
    unsigned long reached_timers;
    unsigned long outcomes;
    /* The BIP commands the application put in the slot, and the echo's verdicts (ports/host/echo.c). */
    unsigned long bip_issued;
    unsigned long echo_verdicts;
    /* Scripts in which the echo got past its OPEN CHANNEL, and the furthest step of the script being played. */
    unsigned long echo_past_open;
    uint8_t echo_deepest;
} fuzz_app;

static urdos_sw fuzz_on_event(urdos_card *c, uint8_t event, const uint8_t *objects, uint16_t len)
{
    (void)c;
    (void)event;
    (void)objects;
    (void)len;
    fuzz_app.reached_events++;
    return ((++fuzz_app.envelopes % 5u) == 0u) ? URDOS_SW_TOOLKIT_BUSY : URDOS_SW_OK;
}

static urdos_sw fuzz_on_timer(urdos_card *c, uint8_t timer, const uint8_t value[3])
{
    (void)c;
    (void)timer;
    (void)value;
    fuzz_app.reached_timers++;
    return ((++fuzz_app.envelopes % 5u) == 0u) ? URDOS_SW_TOOLKIT_BUSY : URDOS_SW_OK;
}

static void fuzz_on_outcome(urdos_card *c, const uint8_t *response, uint16_t len)
{
    (void)c;
    (void)response;
    (void)len;
    fuzz_app.outcomes++;
}

static void fuzz_run(urdos_card *c)
{
    switch (++fuzz_app.turns % 23u) {
    case 3u:
        (void)urdos_cat_provide_local_information(c, 0x21u, (uint8_t)((fuzz_app.turns / 23u) % 4u));
        break;
    case 9u:
        (void)urdos_cat_timer(c, 0x21u, (uint8_t)((fuzz_app.turns / 23u) % 3u), 1u, 1u + fuzz_app.turns);
        break;
    case 17u:
        (void)urdos_cat_refresh(c, 0x21u, ((fuzz_app.turns / 23u) % 2u == 0u) ? 0x04u : 0x09u);
        break;
    /* The five of BIP, a channel and a length from the turn: some no terminal's profile offers, some not 1 to 7. */
    case 5u: {
        static const uint8_t address[4] = { 192u, 0u, 2u, 4u };

        fuzz_app.bip_issued += urdos_cat_open_channel(c, 0x21u, (uint8_t)(1u + (fuzz_app.turns / 23u) % 3u), address,
                                                      (uint16_t)fuzz_app.turns, (uint16_t)((fuzz_app.turns * 7u) % 1500u));
        break;
    }
    case 11u: {
        uint8_t data[250];

        memset(data, (int)(fuzz_app.turns & 0xFFu), sizeof(data));
        fuzz_app.bip_issued += urdos_cat_send_data(c, 0x21u, (uint8_t)((fuzz_app.turns / 23u) % 9u), data,
                                                   (uint16_t)((fuzz_app.turns * 13u) % sizeof(data)));
        break;
    }
    case 13u:
        fuzz_app.bip_issued += urdos_cat_receive_data(c, 0x21u, (uint8_t)((fuzz_app.turns / 23u) % 9u), (uint8_t)(fuzz_app.turns * 5u));
        break;
    case 19u:
        fuzz_app.bip_issued += urdos_cat_close_channel(c, 0x21u, (uint8_t)((fuzz_app.turns / 23u) % 9u));
        break;
    case 21u:
        fuzz_app.bip_issued += urdos_cat_get_channel_status(c, 0x21u);
        break;
    default:
        break;
    }
}

static const uint8_t fuzz_events[] = { 0x03u, 0x09u, 0x0Au };
static const urdos_toolkit_application fuzz_application = {
    0x21u, fuzz_events, sizeof(fuzz_events), 0x03u, NULL, fuzz_on_outcome, fuzz_on_event, fuzz_on_timer, fuzz_run, NULL,
    NULL,
};
/* With the echo, the test application of the host port: what the terminal sends goes through its readers too. */
static const urdos_toolkit_application *const fuzz_applications[] = { &fuzz_application, &urdos_echo_application, NULL };

/*
 * A receiving application for the secured packets of SMS-PP (core/src/ota.c): TAR B00120, key version 2 (AES-128 keys,
 * a CC of 8) and 3 (AES-256 keys, a CC of 4), a counter for each key version, its message echoed. The generator below
 * builds packets that open with these keys, and emit() bends their bytes now and then.
 */
static const uint8_t ota_tar[3] = { 0xB0u, 0x01u, 0x20u };
static uint8_t ota_counters[16][URDOS_OTA_COUNTER];
static unsigned long ota_envelopes;
static unsigned long ota_processed;
static unsigned long ota_acknowledged;
static unsigned long ota_submitted;
static unsigned long ota_refused;

static void ota_key(uint8_t version, bool kid, uint8_t *key, uint8_t *len)
{
    uint8_t i;

    *len = (version == 2u) ? 16u : 32u;
    for (i = 0u; i < *len; i++) {
        key[i] = (uint8_t)((kid ? 0x80u : 0x00u) + version * 0x10u + i);
    }
}

static bool fuzz_ota_keys(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, urdos_ota_keys *set)
{
    (void)self;
    (void)c;
    if (version != 2u && version != 3u) {
        return false;
    }
    memset(set, 0, sizeof(*set));
    ota_key(version, false, set->kic, &set->kic_len);
    ota_key(version, true, set->kid, &set->kid_len);
    set->cc_len = (version == 2u) ? 8u : 4u;
    return true;
}

static bool fuzz_ota_counter(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    memcpy(value, ota_counters[version & 0x0Fu], URDOS_OTA_COUNTER);
    return true;
}

static bool fuzz_ota_set_counter(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    memcpy(ota_counters[version & 0x0Fu], value, URDOS_OTA_COUNTER);
    return true;
}

static void fuzz_ota_process(const urdos_ota_receiver *self, urdos_card *c, const uint8_t *message, uint16_t len, uint8_t *answer, uint16_t cap, uint16_t *answer_len)
{
    (void)self;
    uint16_t n = (len < cap) ? len : cap;

    (void)c;
    if (cap > URDOS_OTA_ANSWER_MAX) {
        urdos_test_failures++;
        printf("FAILED invariant: a receiver given %u octets of room, more than a Response Packet holds\n", cap);
        n = 0u;
        cap = 0u;
    }
    if (len >= 3u && message[0] == 0xADu) {
        /* 'AD' and two octets: that many octets of answer, as far as the room goes (a PoR over several SMs). */
        uint16_t i;

        n = (uint16_t)((message[1] << 8) | message[2]);
        n = (n < cap) ? n : cap;
        for (i = 0u; i < n; i++) {
            answer[i] = (uint8_t)(i + 1u);
        }
    } else {
        memcpy(answer, message, n);
    }
    *answer_len = n;
    ota_processed++;
}

static const urdos_ota_receiver fuzz_receiver = { { 0xB0u, 0x01u, 0x20u }, 0u, { 0u, 0u }, fuzz_ota_keys, fuzz_ota_counter,
                                                  fuzz_ota_set_counter, fuzz_ota_process };
static const urdos_ota_receiver *const fuzz_receivers[] = { &fuzz_receiver, NULL };

/* A SEND SHORT MESSAGE in the slot, not yet fetched: 'D0', its length, '81 03', the number, then the type. */
static bool ota_sms_waits(void)
{
    return card.proactive.state == URDOS_PROACTIVE_PENDING && card.proactive.len > 7u
           && card.proactive.command[(card.proactive.command[1] == 0x81u) ? 6u : 5u] == 0x13u;
}

/* A status the card sends, by TS 102 225 v19 Table 5 as core/include/urdos/ota.h marks it. */
static bool ota_in_row(unsigned status, unsigned first, unsigned last)
{
    return status >= first && status <= last;
}

static bool ota_status_sent(uint8_t status)
{
#define SENT(first, last, name, use) || ((use) == URDOS_OTA_STATUS_SENT && ota_in_row(status, first, last))
    return false URDOS_OTA_STATUS_TABLE(SENT);
#undef SENT
}

/*
 * Four commands of known lengths for the slot, of types the card issues (SGP.32 v1.3 Annex A.2
 * Table 30): PROVIDE LOCAL INFORMATION, 11 bytes; SET UP EVENT LIST, 15; TIMER MANAGEMENT, 19; and a
 * SEND DATA of 159 bytes, whose length takes two bytes. The generator fetches them by these lengths.
 */
static void seed_proactive(uint8_t control, test_backing backing)
{
    static const uint8_t events[] = { 0x99, 0x02, 0x09, 0x0A };
    static const uint8_t timer[] = { 0xA4, 0x01, 0x01, 0xA5, 0x03, 0x00, 0x00, 0x05 };
    uint8_t data[3 + 144];
    bool issued;

    switch ((control >> 2) & 3u) {
    case 0u:
        issued = urdos_proactive_issue(&card, 0xF0u, 0x26u, 0x00u, 0x82u, NULL, 0u);
        break;
    case 1u:
        issued = urdos_proactive_issue(&card, 0xF0u, 0x05u, 0x00u, 0x82u, events, sizeof(events));
        break;
    case 2u:
        issued = urdos_proactive_issue(&card, 0xF0u, 0x27u, 0x00u, 0x82u, timer, sizeof(timer));
        break;
    default:
        data[0] = 0xB6u;
        data[1] = 0x81u;
        data[2] = 144u;
        memset(&data[3], 0x5Au, 144u);
        issued = urdos_proactive_issue(&card, 0xF0u, 0x43u, 0x01u, 0x21u, data, sizeof(data));
        break;
    }
    if (issued && backing == TEST_ON_BUFFER) {
        proactive_seeded++;
    }
}

/*
 * The second LSE and the base over the two, powered (`cold`) or reset as one card session with LSIs, and MANAGE
 * LSI (configure LSIs) asking MEP-B and two eSIM Ports (SGP.22 v3.1 Table 6d). False when it is not agreed.
 */
static bool mep_start(bool cold)
{
#if URDOS_MEP_ENABLED_MAX > 1u
    static const uint8_t configure[] = { 0x80, 0x7C, 0x04, 0x00, 0x0A, 0x80, 0x01, 0x01, 0x90, 0x02, 0x03, 0x01, 0x91, 0x01, 0x02 };
    static const uint8_t get[] = { 0x00, 0xC0, 0x00, 0x00, 0x0A };
    uint8_t reply[URDOS_RESPONSE_MAX + 2u]; /* urdos_lsi_apdu answers nothing into less */
    size_t n;

    if (cold) {
        urdos_card *lses[2];

        memset(&mep_profile1, 0, sizeof(mep_profile1));
        urdos_card_init_lse(&mep_card1, &urdos_build_features, &mep_fs1);
        lses[0] = &card;
        lses[1] = &mep_card1;
        if (!urdos_lsi_init(&mep_base, lses, 2u)) {
            return false;
        }
        (void)urdos_card_set_platform(&mep_card1, card.platform, &mep_profile1, mep_table1, MEP_TABLE);
    }
    urdos_lsi_power(&mep_base, cold, true);
    n = urdos_lsi_apdu(&mep_base, URDOS_LSI_SELECTED, configure, sizeof(configure), reply, sizeof(reply));
    if (n != 2u || reply[0] != 0x61u) {
        printf("  MANAGE LSI (configure LSIs) answered %u octets, %02X%02X\n", (unsigned)n, n >= 2u ? reply[n - 2u] : 0u, n >= 2u ? reply[n - 1u] : 0u);
        return false;
    }
    n = urdos_lsi_apdu(&mep_base, URDOS_LSI_SELECTED, get, sizeof(get), reply, sizeof(reply));
    if (n != 12u || card.mep_ports != 2u || mep_card1.mep_ports != 2u) {
        printf("  GET RESPONSE of MANAGE LSI: %u octets, ports %u and %u\n", (unsigned)n, card.mep_ports, mep_card1.mep_ports);
        return false;
    }
    return true;
#else
    (void)cold;
    return false;
#endif
}

/* The card loses power and gets it back: with two eSIM Ports both LSEs, the store and the platform. */
static bool mep_cycle(void)
{
#if URDOS_MEP_ENABLED_MAX > 1u
    if (mep_play) {
        urdos_lsi_power_off(&mep_base);
        return power_cycle() && mep_start(true);
    }
#endif
    return power_cycle();
}

/*
 * One command on eSIM Port 1, its answer held as run() holds port 0's to Table 10.16 (STORE DATA of
 * the ISD-R apart), and that port's invariants: its file system the one of the slot the registry
 * names for port 1, every open channel's selection in it, one profile at most on each port.
 */
static uint32_t mep_port1_command(const uint8_t *apdu, size_t len, uint32_t answers)
{
#if URDOS_MEP_ENABLED_MAX > 1u
    const char *name = (len >= 2u) ? command_name(apdu[0], apdu[1]) : NULL;
    unsigned sw;
    uint16_t slot = 0u;
    bool enabled = false;
    uint8_t ch;

    out_len = urdos_card_apdu(&mep_card1, apdu, len, out, sizeof(out));
    commands_run++;
    mep_on_port1++;
    if (out_len != 0u && (out_len < 2u || out_len > URDOS_RESPONSE_MAX + 2u)) {
        urdos_test_failures++;
        printf("FAILED invariant: an answer of %zu bytes on eSIM Port 1\n", out_len);
        return answers;
    }
    if (out_len == 0u) {
        if (mep_card1.powered) {
            urdos_test_failures++;
            printf("FAILED invariant: a powered LSE of eSIM Port 1 gave no answer\n");
        }
        return answers;
    }
    sw = ((unsigned)out[out_len - 2u] << 8) | out[out_len - 1u];
    seen[sw & 0xFFFFu] = 1u;
    answers = urdos_crc32(answers, out, out_len);
    if (name != NULL && apdu[1] != 0xE2u && (sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u && (sw & 0xFF00u) != 0x9100u &&
        !table_10_16_allows(name, sw) && strcmp(name, "AUTHENTICATE") != 0) {
        urdos_test_failures++;
        printf("FAILED Table 10.16: %s on eSIM Port 1 answered %04X, which its column does not have\n", name, sw);
    }
    if (mep_card1.platform != NULL) {
        enabled_per_port(mep_card1.platform);
    }
    if (!mep_card1.powered || mep_card1.platform == NULL) {
        return answers;
    }
    if (!urdos_platform_current_on(mep_card1.platform, 1u, &slot, &enabled) || mep_card1.profile == NULL || !mep_card1.profile->open ||
        mep_card1.profile->slot != slot || mep_card1.profile->fs != mep_card1.fs) {
        urdos_test_failures++;
        printf("FAILED invariant: eSIM Port 1's file system is not the one of the slot the registry names for it (%u)\n", (unsigned)slot);
        return answers;
    }
    for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
        const urdos_selection *sel = (ch == mep_card1.channel) ? &mep_card1.sel : &mep_card1.channels[ch];

        if ((mep_card1.channels_open & (1u << ch)) != 0u && !selection_sound_in(mep_card1.fs, sel)) {
            urdos_test_failures++;
            printf("FAILED invariant: channel %u's selection on eSIM Port 1 is not in its file system\n", (unsigned)ch);
        }
    }
#else
    (void)apdu;
    (void)len;
#endif
    return answers;
}

static uint32_t play(const uint8_t *data, size_t size, test_backing backing)
{
    uint32_t answers = 0u;
    bool fcp_pending = false; /* The response GET RESPONSE takes is an FCP's */
    size_t at = 0u;
    /*
     * One script in eight runs on an image with Milenage, one on an image with Tuak and one on
     * an image whose USIM computes its concealed identity: decided by the script, so that every
     * storage agrees.
     */
    static const char *const suci_infos[] = {
        /* Profile A; profile B; the null scheme; profile B ahead of profile A with a key each. */
        "A0020101 A125 80011B 8120 5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650",
        "A0020201 A146 80012C 8141 0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
        "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4",
        "A0020000",
        "A0040201 0102 A16A 80012C 8141 0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
        "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4 80011B 8120 5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650",
    };
    unsigned kind = (size > 1u) ? (unsigned)((data[0] + data[1] + size) % 8u) : 0u;
    unsigned image = (forced_image != 0u) ? forced_image : (kind == 4u) ? TEST_IMAGE_BERTLV : (kind == 5u) ? TEST_IMAGE_MILENAGE : (kind == 6u) ? TEST_IMAGE_TUAK : (kind == 7u) ? TEST_IMAGE_SUCI
                     : (kind == 3u) ? (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS) : 0u;

    played_image = image;
    ephemeral_count = 0u;
    urdos_toolkit_applications = fuzz_applications;
    urdos_ota_receivers = fuzz_receivers;
    memset(ota_counters, 0, sizeof(ota_counters));
    fuzz_app.turns = 0u;
    fuzz_app.envelopes = 0u;
    fuzz_app.echo_deepest = 0u;
    urdos_echo_reset();
    /* Which of the four: the same sum's next two bits, so that the scripts' lengths spread them. */
    test_image_suci_info = suci_infos[(size > 1u) ? (unsigned)(((data[0] + data[1] + size) / 8u) % 4u) : 0u];
    /* On the store, half the scripts with its pages ciphered as the workstation keeps them. */
    test_store_cipher = (backing != TEST_ON_BUFFER && (size % 2u) == 0u) ? &urdos_host_store_cipher : NULL;
    on_ciphered_store += test_store_cipher != NULL;
#if URDOS_MEP_ENABLED_MAX > 1u
    /* The crypto library's arena starts again with the card of port 0: what port 1 had alive goes first. */
    if (mep_card1.powered) {
        urdos_card_power_off(&mep_card1);
    }
#endif
    fresh_on(backing, image);
    mep_port_now = 0u;
    if (mep_play && !mep_start(true)) {
        urdos_test_failures++;
        printf("FAILED the card of two eSIM Ports does not start\n");
        return answers;
    }
    /*
     * Half the scripts on the card as a build without the optional applications has it, their RAM not given,
     * so that the paths without it (a reset's clear, the wipe, an ENVELOPE) run under the sanitizers as well.
     */
    if (((size / 2u) % 2u) == 0u) {
        urdos_scws_local_attach(&card, NULL);
        urdos_ui_attach(&card, NULL);
        urdos_ecat_attach(&card, NULL);
    }
    walk_tables = true;
    test_store_cipher = NULL;
    test_image_suci_info = "A0020000";
    (void)test_stored_seed(seed_at_session);
    euicc_slot_before = (card.profile != NULL) ? card.profile->slot : 0u;
    if (backing == TEST_ON_BUFFER) {
        on_milenage += image == TEST_IMAGE_MILENAGE;
        on_tuak += image == TEST_IMAGE_TUAK;
        on_suci += image == TEST_IMAGE_SUCI;
        on_bertlv += image == TEST_IMAGE_BERTLV;
    }
    extended_seen = false;
    while (at < size) {
        size_t len = data[at++];
        unsigned sw;
        unsigned done;
        bool sms_before;

        if (len == 0xFFu) {
            uint8_t control = (at < size) ? data[at++] : 0u;

            walk_tables = true;
            if ((control & 1u) != 0u) {
                /* Two eSIM Ports: a reset of the UICC resets every LSE (TS 102 221 v18.4 clause 8.10). */
                if (mep_play) {
                    (void)mep_start(false);
                } else {
                    urdos_card_reset(&card);
                }
            } else if ((control & 2u) != 0u) {
                seed_proactive(control, backing);
                invariants();
                continue;
            } else if (!mep_cycle()) {
                urdos_test_failures++;
                printf("FAILED the card does not start again after losing power\n");
                return answers;
            }
            extended_seen = false;
            walk_tables = true;
            invariants();
            continue;
        }
        if (mep_play && len == 0xFEu) {
            mep_port_now = (at < size) ? (uint8_t)(data[at++] & 1u) : 0u;
            continue;
        }
        if (len > size - at) {
            len = size - at;
        }
        if (mep_play && mep_port_now != 0u) {
            answers = mep_port1_command(&data[at], len, answers);
            at += len;
            continue;
        }
        sms_before = ota_sms_waits();
        sw = run(&data[at], len); /* run() holds the status word against Table 10.16 */
        seen[sw & 0xFFFFu] = 1u;
        /*
         * What the command did, whatever the session: '91 XX' is '90 00' with a proactive command
         * waiting, '62 F2' and '63 F2' are '62 F1' and '63 F1' (TS 102 221 v18.4 Tables 10.7 and 10.9).
         */
        done = ((sw & 0xFF00u) == 0x9100u) ? 0x9000u : (sw == 0x62F2u) ? 0x62F1u : (sw == 0x63F2u) ? 0x63F1u : sw;
        if (len >= 1u && card.channel != 0u && sw != 0x6881u && sw != 0u) {
            on_other_channels++;
        }
        held_elsewhere += sw == 0x6985u;
        if (backing == TEST_ON_BUFFER) {
            domain_selected += card.sel.application == URDOS_APPLICATION_SD;
            domain_initiated += len >= 2u && data[at + 1u] == 0x50u && sw == 0x611Du;
        }
        walk_tables = walk_tables || (len >= 2u && data[at + 1u] == 0xE4u);
        /* CREATE FILE, DELETE FILE and RESIZE FILE that did what they were asked (TS 102 222 v17.1). */
        if (len >= 2u && (data[at + 1u] == 0xE0u || data[at + 1u] == 0xE4u || data[at + 1u] == 0xD4u) && done == 0x9000u) {
            admin_done[(data[at + 1u] == 0xE0u) ? 0 : (data[at + 1u] == 0xE4u) ? 1 : 2]++;
        }
        /* TS 102 223 v18.3 clause 6.3: '91 XX' with the length of the command that waits, and only while one does. */
        if ((sw & 0xFF00u) == 0x9100u || sw == 0x62F2u || sw == 0x63F2u) {
            if (card.proactive.state != URDOS_PROACTIVE_PENDING || !card.terminal.profile_received
                || ((sw & 0xFF00u) == 0x9100u && (sw & 0xFFu) != card.proactive.len)) {
                urdos_test_failures++;
                printf("FAILED invariant: status %04X with a proactive session in state %u, a command of %u bytes\n", sw,
                       card.proactive.state, card.proactive.len);
            }
            proactive_announced += backing == TEST_ON_BUFFER;
        }
        if (backing == TEST_ON_BUFFER && len >= 2u && data[at + 1u] == 0x12u && sw == 0x9000u && out_len > 2u) {
            proactive_fetched++;
        }
        if (backing == TEST_ON_BUFFER && len >= 2u && data[at + 1u] == 0x14u) {
            proactive_answered += sw == 0x9000u;
            proactive_refused += sw == 0x6F00u;
        }
        if (backing == TEST_ON_BUFFER && len >= 2u && image == TEST_IMAGE_BERTLV &&
            (done == 0x9000u || done == 0x62F1u || done == 0x63F1u || (sw & 0xFF00u) == 0x6100u)) {
            retrieved += data[at + 1u] == 0xCBu;
            set_data += data[at + 1u] == 0xDBu;
        }
        if (backing == TEST_ON_BUFFER && len >= 2u && data[at + 1u] == 0x84u && done == 0x9000u && out_len > 2u) {
            challenges++;
        }
        /*
         * An SMS-PP download: a status the card sends or none, an acknowledgement of at most 128 octets (TS 31.111 v19.4
         * clause 7.1.1.2), and a Proof of Receipt by SEND SHORT MESSAGE only to a terminal that offers it (byte 4 bit 2).
         */
        if (len > 6u && data[at + 1u] == 0xC2u && data[at + 5u] == 0xD1u) {
            if (card.ota.last_status != 0xFFu && !ota_status_sent(card.ota.last_status)) {
                urdos_test_failures++;
                printf("FAILED invariant: status %02X of a secured packet the card never sends\n", card.ota.last_status);
            }
            if ((sw & 0xFF00u) == 0x6100u && (sw & 0xFFu) > 128u) {
                urdos_test_failures++;
                printf("FAILED invariant: an acknowledgement of %u octets for SMS-PP\n", sw & 0xFFu);
            }
            if (backing == TEST_ON_BUFFER) {
                ota_envelopes++;
                ota_acknowledged += (sw & 0xFF00u) == 0x6100u;
                ota_refused += card.ota.last_status != 0xFFu && card.ota.last_status != 0x00u;
            }
        }
        /* The command that put a SEND SHORT MESSAGE in the slot did so for a terminal that offers it. */
        if (!sms_before && ota_sms_waits()) {
            if (!urdos_terminal_offers(&card, 4u, 2u)) {
                urdos_test_failures++;
                printf("FAILED invariant: SEND SHORT MESSAGE to a terminal that does not offer it\n");
            }
            ota_submitted += backing == TEST_ON_BUFFER;
        }
        /*
         * A concealed identity that left the card whole: tag 'A1', a length that is the answer's,
         * '01' for an IMSI, a scheme the card has. With a scheme that conceals, its ephemeral
         * public key is one this card never gave before, across resets and power cycles.
         */
        if (len >= 2u && data[at + 1u] == 0x78u && done == 0x9000u && out_len > 2u) {
            unsigned scheme = (out_len >= 12u) ? out[8] : 0xFFu;

            if (out_len < 12u || out[0] != 0xA1u || out[1] != out_len - 4u || out[2] != 0x01u || scheme > 2u ||
                (scheme != 0u && out_len < 10u + 32u + 2u)) {
                urdos_test_failures++;
                printf("FAILED invariant: a concealed identity of %zu bytes that is none\n", out_len);
            } else {
                unsigned k;

                if (backing == TEST_ON_BUFFER) {
                    identities[scheme]++;
                }
                for (k = 0u; scheme != 0u && k < ephemeral_count; k++) {
                    if (memcmp(ephemeral[k], &out[10], 32u) == 0) {
                        urdos_test_failures++;
                        printf("FAILED invariant: the card gave an ephemeral public key a second time\n");
                    }
                }
                if (scheme != 0u && ephemeral_count < EPHEMERAL_KEPT) {
                    memcpy(ephemeral[ephemeral_count++], &out[10], 32u);
                }
            }
        }
        if (backing == TEST_ON_BUFFER && len >= 2u && data[at + 1u] == 0x88u && card.sel.adf == tree.usim &&
            (sw == 0x9862u || (sw & 0xFF00u) == 0x6100u)) {
            judged_milenage += image == TEST_IMAGE_MILENAGE;
            judged_tuak += image == TEST_IMAGE_TUAK;
        }
        {
            uint32_t open = card.channels_open;
            unsigned count = 0u;

            extended_open += (open >> 4) != 0u;
            while (open != 0u) {
                count += open & 1u;
                open >>= 1;
            }
            if (count > most_open) {
                most_open = count;
            }
        }
        if (done == 0x9000u && len > 7u && data[at + 1u] == 0xAAu && data[at + 5u] == 0xA9u) {
            /* A TERMINAL CAPABILITY the card took: this file's own reading of whether tag '81' is in it. */
            size_t i = 7u;
            size_t end = 7u + data[at + 6u];

            while (i + 2u <= end && end <= len) {
                if (data[at + i] == 0x81u) {
                    extended_seen = true;
                }
                i += 2u + data[at + i + 1u];
            }
        }
        if (card.platform != NULL && len >= 2u && data[at + 1u] == 0x12u && out_len >= 9u && out[0] == 0xD0u && out[5] == 0x01u) {
            euicc_refreshes++;
        }
        if (card.platform != NULL && len >= 7u && data[at + 1u] == 0xE2u && (data[at + 5u] == 0xBFu) && data[at + 6u] >= 0x31u &&
            data[at + 6u] <= 0x33u && (done == 0x9000u || (sw & 0xFF00u) == 0x6100u)) {
            euicc_answered++;
            euicc_deleted += data[at + 6u] == 0x33u && done == 0x9000u && (data[at + 2u] & 0x01u) == 0u;
        }
        /*
         * An FCP holds the card's available memory ('83' in 'A5') and a directory's total size ('81', TS 102 221
         * v18.4 clause 11.1.1.4), which follow the storage a card is on, in value and length, and so do the '61 XX'
         * and '6C XX' that announce it. Of SELECT and STATUS, and of a GET RESPONSE whose last other command (on
         * any channel: a slight over-approximation) was one of them, only the first octet of the status word is
         * compared across the storages; every other answer whole, a GET RESPONSE of AUTHENTICATE's data included.
         */
        if (len >= 2u && data[at + 1u] != 0xC0u) {
            fcp_pending = data[at + 1u] == 0xA4u || data[at + 1u] == 0xF2u;
        }
        if (len >= 2u && (data[at + 1u] == 0xA4u || data[at + 1u] == 0xF2u || (data[at + 1u] == 0xC0u && fcp_pending))) {
            uint8_t sw1 = out_len >= 2u ? out[out_len - 2u] : 0u;

            answers = urdos_crc32(answers, &sw1, 1u);
        } else {
            answers = urdos_crc32(answers, out, out_len);
        }
        if (keep_answers && kept_count[kept_side] < KEPT_ANSWERS) {
            kept_answer *k = &kept[kept_side][kept_count[kept_side]++];

            k->at = at;
            k->len = len;
            k->out_len = out_len;
            memcpy(k->out, out, out_len);
            {
                uint16_t off = 0u;
                uint16_t on = 0u;
                uint8_t ch;

                k->state = card.channels_open ^ ((uint32_t)card.channel << 24);
                for (ch = 0u; ch < URDOS_CHANNELS_MAX; ch++) {
                    k->state = k->state * 31u + ((ch == card.channel) ? card.sel.application : card.channels[ch].application);
                }
                k->state = k->state * 31u + ((card.profile != NULL && card.profile->open) ? card.profile->slot : 0xFFu);
                k->state = k->state * 31u + ((card.platform != NULL && urdos_platform_marked(card.platform, &off, &on)) ? (uint32_t)off * 7u + on : 0u);
                k->state = k->state * 31u + (urdos_isdr_reset_pending(&card) ? 1u : 0u) + (card.terminal.profile_received ? 2u : 0u) +
                           (uint32_t)card.proactive.state * 4u;
            }
        }
        commands_run++;
        if (out_len > 2u) {
            with_data++;
        }
        if (out_len != 0u && (out_len < 2u || out_len > URDOS_RESPONSE_MAX + 2u)) {
            urdos_test_failures++;
            printf("FAILED invariant: an answer of %zu bytes\n", out_len);
        }
        if (out_len == 0u && card.powered) {
            urdos_test_failures++;
            printf("FAILED invariant: a powered card gave no answer\n");
        }
        invariants();
        if (urdos_echo_now()->step > fuzz_app.echo_deepest) {
            fuzz_app.echo_deepest = urdos_echo_now()->step;
        }
        at += len;
    }
    if (backing != TEST_ON_BUFFER && card_flash.violation) {
        urdos_test_failures++;
        printf("FAILED the store broke a rule of the flash\n");
    }
    if (backing == TEST_ON_BUFFER) {
        fuzz_app.echo_verdicts += urdos_echo_now()->verdict != URDOS_ECHO_NONE;
        fuzz_app.echo_past_open += fuzz_app.echo_deepest > URDOS_ECHO_OPENING;
    }
    return answers;
}

static unsigned long on_store;

/* The scripts given to LLVMFuzzerTestOneInput so far; a part of a run starts it at its first script's number. */
static unsigned long one_input_count;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned long scripts = one_input_count++;
    uint32_t answers = play(data, size, TEST_ON_BUFFER);

    /*
     * Every thirty-second script a second and third time, with the card on the store in each of its two
     * geometries: every answer has to be the one the card on a plain buffer gave. By turns the file system is on
     * the store itself and on a slice of it; all four on every pick took the run under the sanitizers past
     * its time.
     */
    if (scripts % 32u == 0u) {
        bool sliced = ((scripts + 1u) / 32u) % 2u == 1u;

        if (play(data, size, sliced ? TEST_ON_SLICE_PAGE : TEST_ON_STORE_PAGE) != answers ||
            play(data, size, sliced ? TEST_ON_SLICE_SECTOR : TEST_ON_STORE_SECTOR) != answers) {
            urdos_test_failures++;
            printf("FAILED script %lu: the card on the store answers differently from the card on a buffer\n", scripts);
        }
        on_store++;
    }
    return 0;
}

#ifndef URDOS_LIBFUZZER

static uint32_t rng_state = 0x53494D4Fu;

static uint32_t rng(void)
{
    /* xorshift32: the same scripts on every run and every machine. */
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static uint8_t pick(const uint8_t *values, size_t count)
{
    return values[rng() % count];
}

/* The longest command a script can carry (LLVMFuzzerTestOneInput: a length octet, 'FF' a control). */
#define SCRIPT_COMMAND_MAX 254u

static size_t command(uint8_t *apdu)
{
    static const uint8_t ins[] = { 0xA4, 0xA4, 0xA4, 0xB0, 0xB0, 0xB2, 0xB2, 0xA2, 0xA2, 0xF2, 0xC0, 0xD6, 0xDC, 0x20, 0x24,
                                   0x26, 0x28, 0x2C, 0x10, 0x88, 0xAA, 0xAA, 0xC2, 0xC2, 0x12, 0x14, 0x04, 0x44, 0x32, 0x32,
                                   0x70, 0x70, 0x70, 0x84, 0x78, 0xCB, 0xCB, 0xDB, 0xDB, 0x50, 0x50, 0x82 };
    /* Tags of RETRIEVE DATA and SET DATA: the image's objects, others in the ranges, '5C', and some that are no tag. */
    static const uint8_t tags[][3] = { { 1, 0x81 }, { 1, 0xA2 }, { 1, 0x83 }, { 1, 0x84 }, { 1, 0x85 }, { 1, 0x5C }, { 2, 0x9F, 0x1F },
                                       { 1, 0x9E }, { 2, 0xBF, 0x7F }, { 1, 0x01 }, { 2, 0x9F, 0x00 }, { 1, 0x86 } };
    static const uint8_t p1_select[] = { 0x00, 0x00, 0x01, 0x03, 0x04, 0x04, 0x08, 0x08, 0x09, 0x02, 0x80 };
    static const uint8_t p2_select[] = { 0x04, 0x04, 0x0C, 0x0C, 0x00, 0x0D, 0x0E, 0x0F, 0x4C, 0x44, 0x2C, 0x14 };
    static const uint8_t edge[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x14, 0x15, 0x18, 0x1E, 0x1F, 0x2C,
                                    0x5C, 0x7F, 0x80, 0x81, 0x82, 0x87, 0x9E, 0x9F, 0xB4, 0xFC, 0xFE, 0xFF };
    static const uint8_t fids[][2] = { { 0x3F, 0x00 }, { 0x7F, 0xFF }, { 0x2F, 0xE2 }, { 0x2F, 0x00 }, { 0x2F, 0x05 }, { 0x7F, 0x10 },
                                       { 0x5F, 0x3A }, { 0x4F, 0x30 }, { 0x6F, 0x07 }, { 0x6F, 0x0B }, { 0x6F, 0x0C }, { 0x6F, 0x3B },
                                       { 0x6F, 0x1E }, { 0x6F, 0x20 }, { 0x5F, 0x3B }, { 0x5F, 0x3C }, { 0x4F, 0x20 }, { 0x6F, 0x06 },
                                       { 0x6F, 0x4F }, { 0x12, 0x34 }, { 0x6F, 0x3C }, { 0x5F, 0x3D }, { 0x4F, 0x22 }, { 0x6F, 0x3D },
                                       { 0x6F, 0x39 }, { 0x6F, 0xF1 }, { 0x6F, 0xF2 } };
    static const uint8_t usim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    static uint8_t domain[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 };
    /* INITIALIZE UPDATE's key versions: the image's SCP03 set, the default, an SCP80 one, none, above '6F'. */
    static const uint8_t kvn[] = { 0x30, 0x30, 0x00, 0x02, 0x31, 0x70 };
    /* EXTERNAL AUTHENTICATE's levels (Amendment D v1.1.2 Table 7-6) and two it does not have. */
    static const uint8_t levels[] = { 0x00, 0x01, 0x03, 0x11, 0x13, 0x33, 0x02, 0x31 };
    size_t n = 0u;
    uint8_t which = pick(ins, sizeof(ins));
    uint32_t r = rng();
    size_t i;
    size_t parts;

    apdu[n++] = ((r & 0x1Fu) == 0u) ? (uint8_t)(r >> 8)
                : (which == 0xF2u || which == 0x10u || which == 0xAAu || which == 0xC2u || which == 0x12u || which == 0x14u ||
                   which == 0x32u || which == 0xCBu || which == 0xDBu || which == 0x50u) ? 0x80u
                : (which == 0x82u) ? 0x84u
                : 0x00u;
    apdu[n++] = ((r & 0x3E0u) == 0u) ? (uint8_t)(r >> 16) : which;
    switch (which) {
    case 0xA4:
        apdu[n++] = pick(p1_select, sizeof(p1_select));
        apdu[n++] = pick(p2_select, sizeof(p2_select));
        if (apdu[2] == 0x04u) {
            size_t len = 1u + rng() % 17u;
            /* One in three a name of the profile's security domains (TEST_IMAGE_DOMAINS), whole or cut. */
            const uint8_t *name = ((rng() % 3u) == 0u) ? domain : usim;
            size_t known = (name == domain) ? sizeof(domain) : sizeof(usim);

            if (name == domain) {
                apdu[3] = ((rng() & 1u) != 0u) ? 0x00u : 0x02u;
                domain[7] = (uint8_t)(rng() % 5u);
            }
            apdu[n++] = (uint8_t)len;
            for (i = 0u; i < len; i++) {
                apdu[n++] = (i < known) ? name[i] : (uint8_t)rng();
            }
            if ((rng() & 7u) == 0u) {
                apdu[5u + rng() % len] ^= 0x04u; /* the ISIM's name, or no name at all */
            }
        } else {
            parts = rng() % 4u;
            apdu[n++] = (uint8_t)(parts * 2u + ((rng() & 15u) == 0u ? 1u : 0u));
            for (i = 0u; i < parts; i++) {
                const uint8_t *fid = fids[rng() % (sizeof(fids) / sizeof(fids[0]))];

                apdu[n++] = fid[0];
                apdu[n++] = fid[1];
            }
            if ((apdu[4] & 1u) != 0u) {
                apdu[n++] = (uint8_t)rng();
            }
        }
        if ((rng() & 3u) == 0u) {
            apdu[n++] = 0x00u; /* an Le byte */
        }
        break;
    case 0xA2:
        apdu[n++] = pick(edge, sizeof(edge));
        apdu[n++] = pick(edge, sizeof(edge));
        parts = 1u + rng() % 24u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (i < 2u && (rng() & 1u) != 0u) ? pick(edge, sizeof(edge)) : (uint8_t)(0xA0u + (rng() % 3u) + ((rng() & 1u) ? 0x10u : 0u));
        }
        break;
    case 0xD6:
    case 0xDC:
    case 0x20:
    case 0x24:
    case 0x26:
    case 0x28:
    case 0x2C:
    case 0x10:
        apdu[n++] = pick(edge, sizeof(edge));
        apdu[n++] = pick(edge, sizeof(edge));
        parts = rng() % 20u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (uint8_t)rng();
        }
        break;
    case 0xCB:
    case 0xDB: {
        /* Mostly a block of Table 11.35: a first one with a tag, a next or a repeated one; SET DATA's with a length and data. */
        static const uint8_t p2s[] = { 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x40, 0x9C, 0xA0, 0xC0, 0x01 };
        const uint8_t *tag = tags[rng() % (sizeof(tags) / sizeof(tags[0]))];
        uint8_t p2 = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : pick(p2s, sizeof(p2s));

        apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        apdu[n++] = p2;
        if (which == 0xCBu && (p2 & 0x80u) == 0u) {
            static const uint8_t les[] = { 0x00, 0x00, 0x01, 0x10, 0x32, 0xFF };

            apdu[n++] = pick(les, sizeof(les));
        } else if ((p2 & 0xC0u) == 0x80u || (p2 & 0x80u) != 0u) {
            size_t at = n++;
            uint32_t value = ((rng() & 3u) == 0u) ? rng() % 600u : rng() % 24u;
            size_t part;

            for (i = 0u; i < tag[0]; i++) {
                apdu[n++] = tag[1u + i];
            }
            if (which == 0xDBu && (rng() % 5u) != 0u) {
                if (value < 0x80u) {
                    apdu[n++] = (uint8_t)value;
                } else if (value < 0x100u) {
                    apdu[n++] = 0x81u;
                    apdu[n++] = (uint8_t)value;
                } else {
                    apdu[n++] = 0x82u;
                    apdu[n++] = (uint8_t)(value >> 8);
                    apdu[n++] = (uint8_t)(value & 0xFFu);
                }
                part = ((rng() & 7u) == 0u) ? value + 1u : rng() % (value + 1u);
                for (i = 0u; i < part && n < SCRIPT_COMMAND_MAX; i++) {
                    apdu[n++] = (uint8_t)rng();
                }
            }
            apdu[at] = (uint8_t)(n - at - 1u);
        } else {
            size_t at = n++;

            parts = 1u + rng() % 40u;
            for (i = 0u; i < parts; i++) {
                apdu[n++] = (uint8_t)rng();
            }
            apdu[at] = (uint8_t)parts;
        }
        break;
    }
    case 0x78:
        /* Mostly as TS 31.102 clause 7.5.2 has it: P1 '00', a context in P2 and an Le. */
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : (uint8_t)(1u + (rng() & 1u));
        if ((rng() & 15u) != 0u) {
            static const uint8_t les[] = { 0x00, 0x00, 0x0F, 0x37, 0x38, 0x08, 0xFF };

            apdu[n++] = ((rng() & 7u) == 0u) ? (uint8_t)rng() : pick(les, sizeof(les));
        }
        break;
    case 0x84:
        /* Mostly as clause 11.1.18.2 has it: P1 and P2 '00' and an Le. */
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        if ((rng() & 15u) != 0u) {
            apdu[n++] = ((rng() & 3u) == 0u) ? (uint8_t)rng() : 0x08u;
        }
        break;
    case 0x70:
        /* Mostly an open as Table 11.20 has it, or the close of one of the first channels. */
        if ((rng() % 3u) != 0u) {
            apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
            apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
            if ((rng() & 15u) != 0u) {
                apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x01u;
            }
        } else {
            apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x80u;
            apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : (uint8_t)(1u + rng() % 5u);
            if ((rng() & 7u) == 0u) {
                apdu[n++] = (uint8_t)(rng() & 1u);
            }
        }
        break;
    case 0x04:
    case 0x44:
        /* A form of Table 11.17 most of the time, with an identifier or a path of files the image has. */
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : (uint8_t)((rng() % 3u == 0u) ? 0x00u : 0x08u + (rng() & 1u));
        apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        parts = rng() % 4u;
        apdu[n++] = (uint8_t)(parts * 2u + ((rng() & 15u) == 0u ? 1u : 0u));
        for (i = 0u; i < parts; i++) {
            const uint8_t *fid = fids[rng() % (sizeof(fids) / sizeof(fids[0]))];

            apdu[n++] = fid[0];
            apdu[n++] = fid[1];
        }
        if ((apdu[4] & 1u) != 0u) {
            apdu[n++] = (uint8_t)rng();
        }
        break;
    case 0x32:
        apdu[n++] = ((rng() & 3u) == 0u) ? pick(edge, sizeof(edge)) : (uint8_t)((rng() & 1u) != 0u ? 0x00u : 0x89u);
        apdu[n++] = ((rng() & 15u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        parts = ((rng() & 3u) == 0u) ? rng() % 8u : 3u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = ((rng() & 1u) != 0u) ? 0x00u : (uint8_t)rng();
        }
        break;
    case 0x88:
        /* Mostly a context of the table and a data field of one of the two shapes, so that the algorithm is reached. */
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        apdu[n++] = ((rng() & 3u) == 0u) ? pick(edge, sizeof(edge)) : (uint8_t)(0x80u + (rng() % 5u));
        parts = ((rng() & 3u) == 0u) ? rng() % 40u : ((rng() & 1u) != 0u) ? 34u : 17u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (i == 0u || i == 17u) ? (((rng() & 7u) != 0u) ? 0x10u : pick(edge, sizeof(edge))) : (uint8_t)rng();
        }
        break;
    case 0xAA:
    case 0xC2:
    case 0x14:
        /* Mostly the fixed parameters and a template that fits, so that what is inside gets read. */
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        apdu[n++] = ((rng() & 7u) == 0u) ? pick(edge, sizeof(edge)) : 0x00u;
        parts = rng() % 24u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            if (i == 0u) {
                apdu[n++] = (which == 0xAAu) ? (((rng() & 7u) != 0u) ? 0xA9u : (uint8_t)rng()) : (uint8_t)(0xCEu + (rng() % 24u));
            } else if (i == 1u) {
                apdu[n++] = ((rng() & 3u) != 0u) ? (uint8_t)(parts - 2u) : pick(edge, sizeof(edge));
            } else {
                apdu[n++] = ((rng() & 1u) != 0u) ? (uint8_t)(0x80u + (rng() % 6u)) : (uint8_t)(rng() % 5u);
            }
        }
        break;
    case 0x50:
        /* INITIALIZE UPDATE: mostly as Table 7-2 has it, a host challenge of 8 octets; its answer is '61 1D'. */
        apdu[n++] = pick(kvn, sizeof(kvn));
        apdu[n++] = ((rng() & 7u) == 0u) ? (uint8_t)rng() : 0x00u;
        parts = ((rng() & 7u) == 0u) ? rng() % 12u : 8u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (uint8_t)rng();
        }
        if ((rng() & 1u) != 0u) {
            apdu[n++] = 0x00u;
        }
        break;
    case 0x82:
        /* EXTERNAL AUTHENTICATE: a host cryptogram and a C-MAC the fuzz cannot know, so a refusal that ends the session. */
        apdu[n++] = pick(levels, sizeof(levels));
        apdu[n++] = 0x00u;
        parts = ((rng() & 7u) == 0u) ? rng() % 20u : 16u;
        apdu[n++] = (uint8_t)parts;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (uint8_t)rng();
        }
        break;
    default:
        apdu[n++] = pick(edge, sizeof(edge));
        apdu[n++] = pick(edge, sizeof(edge));
        apdu[n++] = pick(edge, sizeof(edge));
        break;
    }
    /* One command in four is for another channel: mostly one of the first three, now and then an extended one. */
    r = rng();
    if ((r & 3u) == 0u && (apdu[0] & 0x7Fu) == 0u) {
        apdu[0] = ((r & 0x70u) != 0u) ? (uint8_t)(apdu[0] | (1u + (r >> 8) % 3u))
                                       : (uint8_t)(((apdu[0] & 0x80u) != 0u ? 0xC0u : 0x40u) | ((r >> 8) & 0x0Fu));
    }
    /*
     * One command in 32 in the extended form the transports now carry whole (the applet runtime's: '00' and a
     * two-octet Lc; a two-octet Le), which the card's commands, all short (TS 102 221 v18.4 clause 10.1.4), refuse.
     */
    r = rng();
    if ((r & 0x1Fu) == 0u && n >= 5u && n + 3u <= SCRIPT_COMMAND_MAX) {
        size_t lc = apdu[4];

        if (n == 5u) {
            apdu[5] = 0x00u;
            apdu[6] = apdu[4];
            apdu[4] = 0x00u;
            n = 7u;
        } else if (lc != 0u && (n == 5u + lc || n == 6u + lc)) {
            bool le = n == 6u + lc;
            uint8_t le_value = le ? apdu[n - 1u] : 0u;

            memmove(&apdu[7], &apdu[5], lc);
            apdu[4] = 0x00u;
            apdu[5] = 0x00u;
            apdu[6] = (uint8_t)lc;
            n = 7u + lc;
            if (le) {
                apdu[n++] = 0x00u;
                apdu[n++] = le_value;
            }
        }
    }
    /* Now and then the command is cut or grown: every length a transport could hand over. */
    r = rng();
    if ((r & 0x3Fu) == 0u && n > 0u) {
        n = rng() % n;
    } else if ((r & 0x3Fu) == 1u) {
        parts = rng() % 8u;
        for (i = 0u; i < parts; i++) {
            apdu[n++] = (uint8_t)rng();
        }
    }
    /* A script frames a command by one length octet, and 'FF' is a control: 254 octets at most. */
    return (n > SCRIPT_COMMAND_MAX) ? SCRIPT_COMMAND_MAX : n;
}

/* The channel the commands of a scenario go to. */
static uint8_t scenario_channel;

/* One command of a scenario: hex text into the script, with now and then a byte bent to an edge value. */
static size_t emit(uint8_t *script, const char *hex)
{
    static const uint8_t bend[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0C, 0x1F, 0x7F, 0x80, 0x9F, 0xFC, 0xFF };
    size_t len = hex_bytes(hex, &script[1], URDOS_COMMAND_MAX);
    size_t i;

    /* A class of Table 10.5 that has channels takes the number; '80' with FETCH and the like stays as it is. */
    if (len >= 2u && scenario_channel != 0u && script[2] != 0x10u && script[2] != 0xC2u && script[2] != 0x12u && script[2] != 0x14u) {
        script[1] = (scenario_channel < 4u) ? (uint8_t)(script[1] | scenario_channel)
                                            : (uint8_t)(((script[1] & 0x80u) != 0u ? 0xC0u : 0x40u) | (uint8_t)(scenario_channel - 4u));
    }

    for (i = 0u; i < len; i++) {
        if ((rng() % 96u) == 0u) {
            script[1u + i] = pick(bend, sizeof(bend));
        }
    }
    script[0] = (uint8_t)len;
    return len + 1u;
}

/*
 * A scenario: what a terminal does, so that the card's read paths are reached and not only its
 * refusals: maybe an application, a file by path, then reads, searches and status requests of
 * the forms the commands define.
 */
/* Files made, resized and deleted in DFTEST of TEST_IMAGE_RFM (TS 102 222 v17.1, choices 228 to 232), and selected. */
#define ADMIN_COMMANDS \
        "00 A4 00 0C 02 7F4A", "00 E0 00 00 15 62138202412183026F098A01058B036F0601800105", \
        "00 E0 00 00 17 621582044221000483026F0A8A01058B036F060180010C", \
        "00 E0 00 00 1E 621C8202782183025F018A01058B032F060581020100C606900180830101", \
        "00 E0 00 00 1D 621B8202792183026F0B8A01058B036F0601800110A506860120840101", "80 D4 00 00 09 620783026F09800110", \
        "80 D4 00 00 09 620783026F0A800108", "80 D4 00 00 09 620783026F09800100", "80 D4 00 00 0B 620983026F0BA503860110", \
        "80 D4 01 00 0B 620983026F0BA503860108", "00 E4 00 00 02 6F09", "00 E4 00 00 02 6F0A", "00 E4 00 00 02 5F01", \
        "00 E4 00 00 02 6F0B", "00 E4 00 00 02 7F4A", "00 A4 00 0C 02 5F01", "00 A4 00 0C 02 6F09",

static size_t scenario(uint8_t *script, size_t room)
{
    static const char *const applications[] = {
        "00 A4 04 0C 0C A0000000871002FF49FF0589", "00 A4 04 04 0C A0000000871002FF49FF0589", "00 A4 04 0C 07 A0000000871004",
        "00 A4 04 0E 05 A000000087", "00 A4 04 0F 05 A000000087", "00 A4 04 0D 05 A000000087", "00 A4 04 4C 0C A0000000871002FF49FF0589",
    };
    static const char *const files[] = {
        "00 A4 08 0C 02 2FE2", "00 A4 08 04 02 2F00", "00 A4 08 0C 02 2F05", "00 A4 08 0C 04 7F10 6F06", "00 A4 08 0C 06 7F10 5F3A 4F30",
        "00 A4 08 04 04 7F10 6F3B", "00 A4 08 0C 04 7FFF 6F07", "00 A4 08 04 04 7FFF 6F0B", "00 A4 08 0C 04 7FFF 6F0C",
        "00 A4 08 0C 04 7FFF 6F3B", "00 A4 08 0C 04 7FFF 6F20", "00 A4 08 0C 04 7FFF 6F1E", "00 A4 08 0C 04 7FFF 6F1D",
        "00 A4 08 0C 04 7FFF 6F4F", "00 A4 08 0C 06 7FFF 5F3B 4F20", "00 A4 08 0C 04 7FFF 6FE0", "00 A4 00 0C 02 6F0B",
        "00 A4 00 0C 02 5F3B", "00 A4 00 0C 02 7FFF", "00 A4 00 0C 02 3F00", "00 A4 01 0C 02 7F10", "00 A4 03 0C", "00 A4 09 0C 04 5F3A 4F30",
        "00 A4 00 0C",
        /* The files one channel holds alone, by every way to them. */
        "00 A4 08 0C 04 7FFF 6F3C", "00 A4 08 0C 04 7FFF 6F3C", "00 A4 08 0C 04 7FFF 5F3D", "00 A4 08 0C 06 7FFF 5F3D 4F22",
        "00 A4 08 0C 04 7F10 6F3D", "00 A4 00 0C 02 6F3C", "00 A4 00 0C 02 5F3D", "00 A4 09 0C 04 5F3D 4F22",
        /* The BER-TLV EFs of the image that has them. */
        "00 A4 08 0C 04 7FFF 6FF1", "00 A4 08 0C 04 7FFF 6FF1", "00 A4 08 04 04 7FFF 6FF1", "00 A4 08 0C 04 7FFF 6FF2",
        "00 A4 08 0C 04 7FFF 6FF3",
    };
    static const char *const actions[] = {
        "00 B0 00 00 00", "00 B0 00 00 0A", "00 B0 00 00 09", "00 B0 00 02 02", "00 B0 00 00 FF", "00 B0 01 00 2C", "00 B0 82 00 0A",
        "00 B0 87 00 09", "00 B0 81 00 00", "00 B0 85 01 02", "00 B0 00 2D FF",
        "00 B2 01 04 00", "00 B2 01 04 14", "00 B2 02 04 14", "00 B2 04 04 14", "00 B2 05 04 14", "00 B2 00 04 14", "00 B2 00 02 14",
        "00 B2 00 03 14", "00 B2 00 02 04", "00 B2 00 03 04", "00 B2 01 04 18", "00 B2 02 04 05", "00 B2 01 04 08", "00 B2 01 5C 14",
        "00 B2 00 5A 14", "00 B2 01 B4 08", "00 B2 01 04 04",
        "00 A2 01 04 04 A0A1A2B0", "00 A2 02 05 04 A0A1A2B0", "00 A2 00 04 04 A0A1A2B0", "00 A2 00 05 04 A0A1A2B0",
        "00 A2 01 06 05 04 03 A0A1A2", "00 A2 00 06 04 06 07 A1A2", "00 A2 00 06 04 07 07 B1B2", "00 A2 03 06 05 0C B0 B1B2A0",
        "00 A2 00 06 04 0E A2 B0B1", "00 A2 00 06 04 0F A2 B0B1", "00 A2 01 B4 03 21F2FF", "00 A2 01 B4 08 FFFFFFFFFFFFFF00",
        "00 A2 01 04 02 0202", "00 A2 01 04 05 1111111111",
        "80 F2 00 00 00", "80 F2 00 00 28", "80 F2 00 00 04", "80 F2 00 01 00", "80 F2 01 01 0E", "80 F2 00 0C 00", "80 F2 02 0C 00",
        "00 C0 00 00 00", "00 C0 00 00 17", "00 C0 00 00 2B", "00 C0 00 00 04", "00 C0 00 00 28", "00 C0 00 00 01",
        /* The PIN commands: counters, right and wrong values, state changes, unblocking. */
        "00 20 00 01", "00 20 00 81", "00 2C 00 01", "00 2C 00 81", "00 20 00 0A",
        "00 20 00 81 08 39393939FFFFFFFF", "00 20 00 81 08 31323334FFFFFFFF", "00 20 00 0A 08 3535353535353535",
        "00 20 00 01 08 30303030FFFFFFFF", "00 28 00 01 08 30303030FFFFFFFF", "00 26 00 01 08 30303030FFFFFFFF",
        "00 28 00 01 08 31323334FFFFFFFF", "00 24 00 81 10 39393939FFFFFFFF 39393939FFFFFFFF",
        "00 24 00 01 10 30303030FFFFFFFF 30303030FFFFFFFF", "00 2C 00 81 10 3232323232323232 39393939FFFFFFFF",
        "00 2C 00 01 10 3131313131313131 30303030FFFFFFFF", "00 2C 00 81 10 3132333435363738 39393939FFFFFFFF",
        "00 26 00 0A 08 3535353535353535", "00 26 91 01 08 30303030FFFFFFFF",
        /* Updates of every structure. */
        "00 D6 00 00 02 6465", "00 D6 85 01 01 6E", "00 D6 00 05 02 0000", "00 D6 01 2A 02 CAFE", "00 D6 87 00 09 080910101032547698",
        "00 DC 01 04 05 A1A2A3A4A5", "00 DC 00 02 05 B1B1B1B1B1", "00 DC 00 03 05 C1C1C1C1C1", "00 DC 00 04 05 D1D1D1D1D1",
        "00 DC 00 03 04 0A0A0A0A", "00 DC 01 DC 05 AAAAAAAAAA", "00 DC 02 04 14 A0A1A2B0B1B2A0A1A2A0A1A2FFA0A1A2A3A4A5A6",
        "00 DC 01 04 04 0A0A0A0A",
        /* What a terminal declares, and the toolkit commands of a card that runs no proactive session. */
        "80 AA 00 00 07 A9 05 80 03 01 3C FF", "80 AA 00 00 0D A9 0B 81 00 82 01 01 83 01 07 84 01 05",
        "80 AA 00 00 0E A9 0C C1 02 AA BB 85 01 00 80 03 02 1E 28", "80 AA 00 00 0A A9 08 84 06 01 02 03 04 05 06",
        "80 10 00 00 04 FFFFFF7F", "80 10 00 00 27 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00", "80 C2 00 00 06 D1 04 82 02 82 81", "80 C2 00 00 06 D4 04 82 02 82 81",
        "80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 10", "80 C2 00 00 0D D6 0B 99 01 0A 82 02 82 81 B8 02 81 05",
        "80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 01 A5 03 00 00 10", "80 C2 00 00 0E D7 0C 02 02 82 81 24 01 02 25 03 00 01 00",
        "80 C2 00 00 06 DE 04 82 02 82 81", "80 C2 00 00 07 D7 05 82 02 82 81 00", "80 12 00 00 0F", "80 12 00 00 00",
        "80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00",
        /* Challenges for the keys of the reference image: accepted, re-synchronisation, the GSM context, the other application's. */
        "00 88 00 81 22 10 23553CBE9637A89D218AE64DAE47BF35 10 5219966E3C3EB9B9CCDF9A7D34250733",
        "00 88 00 81 22 10 23553CBE9637A89D218AE64DAE47BF35 10 5219966E3C3EFFFFCCDF9A7D34254175",
        "00 88 00 80 11 10 23553CBE9637A89D218AE64DAE47BF35", "00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48",
        "00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 749DBEDBF2E780001132577497BF5BF8", "00 C0 00 00 3D", "00 C0 00 00 34",
        "00 C0 00 00 10", "00 C0 00 00 0E", "00 C0 00 00 2C",
        /* The counter and the life cycle of files: with and without the PINs their rules ask for. */
        "00 20 00 0A 08 3535353535353535", "00 A4 00 0C 02 6F39", "80 32 00 00 03 000001", "80 32 89 00 03 0000FF", "80 32 00 00 03 FFFFFF",
        "80 32 00 00 01 01", "00 C0 00 00 06", "00 04 00 00 02 6F39", "00 44 00 00 02 6F39", "00 04 00 00", "00 44 00 00",
        "00 04 08 00 04 7FFF 6F39", "00 44 09 00 02 6F39", "00 04 00 00 02 6F3A", "00 44 00 00 02 6F3A", "00 04 00 00 02 6F07",
        "00 B2 01 4C 03", "00 A4 00 04 02 6F39",
        /* Channels, and what is held alone, from whatever channel the scenario is on. */
        "00 70 00 00 01", "00 70 00 00 01", "00 70 80 01", "00 70 80 02", "00 70 80 03", "00 70 80 04", "80 AA 00 00 04 A9028100",
        "00 B0 8A 00 04", "00 D6 8A 00 04 01020304", "00 04 00 00 02 6F3C", "00 44 08 00 04 7FFF 6F3C", "00 A4 00 0C 02 6F3C",
        "00 A4 00 0C 02 4F22", "00 B2 01 04 04", "00 A4 04 0C 0C A0000000871002FF49FF0589", "00 A4 04 4C 0C A0000000871002FF49FF0589",
        /* The concealed identity: asked for in every way, and the files it is computed from read, rewritten and switched off. */
        "80 78 00 01 00", "80 78 00 01 00", "80 78 00 01 0F", "80 78 00 01 37", "80 78 00 01 38", "80 78 00 01 20", "80 78 00 02 00",
        "80 78 00 01", "80 78 01 01 00", "00 C0 00 00 17", "00 C0 00 00 18", "00 A4 04 0C 0C A0000000871002FF49FF0589",
        "00 A4 08 0C 06 7FFF 5FC0 4F0A", "00 A4 08 0C 06 7FFF 5FD0 4F01", "00 A4 08 0C 04 7FFF 6FAD", "00 A4 08 0C 04 7FFF 6F38",
        "00 A4 08 0C 04 7FFF 5FC0", "00 D6 00 00 02 FFFF", "00 D6 00 00 02 2143", "00 D6 00 03 01 03", "00 D6 00 0F 01 00",
        "00 D6 00 00 04 A0020000", "00 D6 00 00 04 A0020102", "00 D6 00 02 02 0C01", "00 04 00 00", "00 44 00 00",
        "00 20 00 0A 08 3535353535353535",
        /* Data objects: read whole and in blocks, written whole, in blocks, again, deleted; the tag list. */
        "80 CB 00 80 01 81", "80 CB 00 80 01 A2", "80 CB 00 80 01 A2", "80 CB 00 80 01 5C", "80 CB 00 80 01 86", "80 CB 00 9C 01 83",
        "80 CB 00 00 00", "80 CB 00 00 00", "80 CB 00 00 32", "80 CB 00 40 00", "00 C0 00 00 00", "00 C0 00 00 32", "00 C0 00 00 04",
        "80 DB 00 80 04 81020304", "80 DB 00 80 02 A205", "80 DB 00 00 02 0102", "80 DB 00 00 03 030405", "80 DB 00 40 02 0102",
        "80 DB 00 80 01 81", "80 DB 00 80 01 A2", "80 DB 00 80 04 9F1F01AA", "80 DB 00 80 05 8582010000", "80 DB 00 80 03 840107",
        "80 DB 00 00 05 0102030405", "80 DB 00 9C 03 8701AA", "00 70 80 01",
        ADMIN_COMMANDS
    };
    size_t n = 0u;
    unsigned steps;
    unsigned k;

    /*
     * Half of the scenarios are for a channel other than the basic one. The card gives the
     * lowest free number, so an open from the basic channel now and then makes them exist.
     */
    scenario_channel = 0u;
    if ((rng() & 3u) == 0u) {
        n += emit(&script[n], ((rng() & 7u) == 0u) ? "80 AA 00 00 04 A9028100" : "00 70 00 00 01");
    }
    if ((rng() & 1u) != 0u) {
        scenario_channel = ((rng() & 15u) != 0u) ? (uint8_t)(1u + rng() % 3u) : (uint8_t)(4u + rng() % 3u);
    }
    if ((rng() & 1u) != 0u) {
        n += emit(&script[n], applications[rng() % (sizeof(applications) / sizeof(applications[0]))]);
    }
    n += emit(&script[n], files[rng() % (sizeof(files) / sizeof(files[0]))]);
    steps = 1u + rng() % 6u;
    for (k = 0u; k < steps && n + URDOS_COMMAND_MAX + 2u < room; k++) {
        n += emit(&script[n], actions[rng() % (sizeof(actions) / sizeof(actions[0]))]);
    }
    return n;
}

/*
 * A file's life in DFTEST: selected, then made, resized, deleted and selected in any order, so that RESIZE FILE and DELETE
 * FILE meet the files CREATE FILE made, on any channel the scenario is on.
 */
/*
 * An eUICC's terminal: a declaration, the ISD-R on a channel, the list, the state functions on both profiles of
 * TEST_IMAGE_SECOND_PROFILE and on what is no profile, in both forms, with GET RESPONSE, a USIM on another channel, PINs,
 * challenges and resets between them.
 */
static size_t euicc_scenario(uint8_t *script, size_t room)
{
    static const char *const declarations[] = { "80AA000005A903830107", "80AA000005A903840101", "80AA000008A906830107840101", "" };
    static const char *const ids[] = {
        "A00C 5A0A " TEST_ICCID, "A00C 5A0A " TEST_ICCID_SECOND, "A012 4F10 A0000005591010FFFFFFFF8900001000",
        "A012 4F10 A0000005591010FFFFFFFF8900001200", "A012 4F10 A0000005591010FFFFFFFF8900001100", "A00C 5A0A 98880221436587099 1F9",
    };
    static const char *const others[] = {
        "80 E2 91 00 03 BF2D00", "80 E2 91 00 06 BF3E035C015A", "00 C0 00 00 00", "00 C0 00 00 06", "00 70 00 00 01", "00 70 80 01 00",
        "00 A4 04 0C 0C A0000000871002FF49FF0589", "00 A4 00 0C 02 2FE2", "00 A4 00 0C 02 3F00", "00 20 00 0B 08 3636363636363636",
        "00 84 00 00 08", "80 F2 00 0C 00", "00 A4 04 00 10 A0000005591010FFFFFFFF8900000100",
        /* REFRESH's way (TS 102 223 v18.3 clause 6.4.7): a profile that offers it and its "eUICC Profile State Change" mode or not, FETCH, an answer. */
        "80 10 00 00 22 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF 20",
        "80 10 00 00 21 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "80 12 00 00 0B",
        "80 14 00 00 0C 810301010982028281830100", "80 14 00 00 0C 810301010982028281830120", "80 14 00 00 0C 810302010982028281830100",
        /* eUICCMemoryReset in both forms (SGP.22 v2.7 clause 5.7.19, SGP.32 v1.3 clause 5.9.5): operational, test, the address, all. */
        "80 E2 91 00 07 BF3404 8202 0780", "80 E2 91 00 07 BF3404 8202 0640", "80 E2 91 00 07 BF3404 8202 0520", "80 E2 91 00 07 BF6404 8202 017F",
    };
    char text[160];
    size_t n = 0u;
    unsigned steps = 2u + rng() % 8u;
    unsigned k;

    if (room < 16u * (URDOS_COMMAND_MAX + 2u)) {
        return 0u;
    }
    scenario_channel = (uint8_t)(rng() % 3u);
    if ((rng() % 4u) == 0u) {
        /* A reset: warm (bit 1 of the control byte) or by power, which carry out a marked change. */
        script[n++] = 0xFFu;
        script[n++] = (uint8_t)(rng() & 0xFDu);
    }
    if (declarations[rng() % 4u][0] != '\0') {
        uint8_t keep = scenario_channel;

        scenario_channel = 0u;
        n += emit(&script[n], declarations[rng() % 3u]);
        scenario_channel = keep;
    }
    n += emit(&script[n], "00 A4 04 00 10 A0000005591010FFFFFFFF8900000100");
    for (k = 0u; k < steps; k++) {
        unsigned which = rng() % 5u;
        const char *id = ids[rng() % 6u];
        const char *p1 = ((rng() % 4u) == 0u) ? "90" : "91";
        const char *refresh = ((rng() % 6u) == 0u) ? "FF" : "00";

        if (which < 2u) {
            /* EnableProfile 'BF31' or DisableProfile 'BF32': the identifier and refreshFlag [1]. */
            size_t id_len = (strlen(id) - 3u) / 2u;

            (void)snprintf(text, sizeof(text), "80 E2 %s 00 %02X BF%s%02X %s 8101%s", p1, (unsigned)(id_len + 6u), which == 0u ? "31" : "32",
                           (unsigned)(id_len + 3u), id, refresh);
        } else if (which == 2u) {
            /* DeleteProfile 'BF33': the CHOICE alone, what follows the 'A0 xx' of the others. */
            const char *choice = strchr(id, ' ') + 1;
            size_t choice_len = (strlen(choice) - 1u) / 2u;

            (void)snprintf(text, sizeof(text), "80 E2 %s 00 %02X BF33%02X %s", p1, (unsigned)(choice_len + 3u), (unsigned)choice_len, choice);
        } else {
            (void)snprintf(text, sizeof(text), "%s", others[rng() % (sizeof(others) / sizeof(others[0]))]);
        }
        n += emit(&script[n], text);
        if ((rng() % 3u) == 0u) {
            n += emit(&script[n], "00 C0 00 00 00");
        }
        if ((rng() % 8u) == 0u) {
            script[n++] = 0xFFu;
            script[n++] = (uint8_t)(rng() & 0xFDu);
        }
    }
    scenario_channel = 0u;
    return n;
}

static size_t admin_scenario(uint8_t *script, size_t room)
{
    static const char *const admin[] = { ADMIN_COMMANDS };
    size_t n = 0u;
    unsigned steps = 3u + rng() % 10u;
    unsigned k;

    scenario_channel = 0u;
    if ((rng() & 3u) == 0u) {
        n += emit(&script[n], "00 70 00 00 01");
        scenario_channel = (uint8_t)(1u + rng() % 3u);
    }
    n += emit(&script[n], "00 A4 00 0C 02 7F4A");
    for (k = 0u; k < steps && n + URDOS_COMMAND_MAX + 2u < room; k++) {
        n += emit(&script[n], admin[rng() % (sizeof(admin) / sizeof(admin[0]))]);
    }
    return n;
}

/*
 * The profile's security domains as an off-card entity meets them (TEST_IMAGE_DOMAINS): a domain selected by its
 * name, whole or cut, first or next; then INITIALIZE UPDATE with each kind of key version, the GET RESPONSE of its 29
 * octets, EXTERNAL AUTHENTICATE with a cryptogram the fuzz cannot know, commands with and without secure messaging, the
 * card's own commands between them, and the session's ends. On the other images the names are nobody's.
 */
static size_t domain_scenario(uint8_t *script, size_t room)
{
    static const char *const names[] = { "00 A4 04 00 08 A000000151000000", "00 A4 04 00 05 A000000151", "00 A4 04 02 05 A000000151",
                                          "00 A4 04 00 08 A000000151000001", "00 A4 04 00 08 A000000151000002", "00 A4 04 02 08 A000000151000000" };
    static const char *const steps[] = {
        "80 50 30 00 08 0102030405060708 00", "80 50 30 00 08 0102030405060708", "80 50 00 00 08 1112131415161718",
        "80 50 31 00 08 2122232425262728", "80 50 02 00 08 0102030405060708", "80 50 70 00 08 0102030405060708",
        "80 50 30 01 08 0102030405060708", "80 50 30 00 07 01020304050607", "84 50 30 00 08 0102030405060708",
        "00 C0 00 00 1D", "84 82 01 00 10 00112233445566778899AABBCCDDEEFF", "84 82 33 00 10 00112233445566778899AABBCCDDEEFF",
        "84 82 00 00 10 00112233445566778899AABBCCDDEEFF", "84 F2 00 0C 08 0011223344556677", "84 F2 00 00 08 0011223344556677 00",
        "80 F2 00 00 00", "80 F2 00 0C", "00 A4 00 0C 02 3F00", "00 A4 04 0C 0C A0000000871002FF49FF0589", "00 70 00 00 01",
        "00 70 80 01 00", "80 10 00 00 04 FFFFFFFF", "80 12 00 00 00", "00 B0 00 00 0A", "04 B0 00 00 08 0011223344556677",
        /* The domains' commands (assignments P, T and U): GET DATA, GET STATUS, SET STATUS, PUT KEY, INSTALL, STORE DATA. */
        "80 CA 00 E0 00", "80 CA 00 66 00", "80 CA 00 CF 00", "80 CA FF 21 00", "80 F2 40 02 02 4F00 00", "80 F2 80 02 02 4F00 00",
        "80 F2 40 03 02 4F00 00", "80 F0 40 83 08 A000000151000001", "80 F0 40 07 08 A000000151000001",
        "80 D8 00 81 05 3388020102", "80 E6 20 00 16 0000 10 A0000005591010FFFFFFFF8900000F00 000000",
        "80 E2 90 00 0E BF2A0B 9109 5350204E616D652032",
    };
    size_t n = 0u;
    unsigned count = 2u + rng() % 9u;
    unsigned k;

    scenario_channel = 0u;
    if ((rng() & 3u) == 0u) {
        n += emit(&script[n], "00 70 00 00 01");
        scenario_channel = (uint8_t)(1u + rng() % 3u);
    }
    n += emit(&script[n], names[rng() % (sizeof(names) / sizeof(names[0]))]);
    for (k = 0u; k < count && n + URDOS_COMMAND_MAX + 2u < room; k++) {
        if ((rng() % 6u) == 0u) {
            n += emit(&script[n], names[rng() % (sizeof(names) / sizeof(names[0]))]);
        } else {
            n += emit(&script[n], steps[rng() % (sizeof(steps) / sizeof(steps[0]))]);
        }
    }
    return n;
}

/*
 * The concealed identity as a terminal asks for it: the USIM, then GET IDENTITY by each length the
 * image's schemes give (the null scheme 15 bytes, profile A 55, profile B 56; tests/test_identity.c),
 * so that every scheme is reached whatever else a script holds.
 */
static size_t identity_scenario(uint8_t *script)
{
    static const char *const asks[] = { "80 78 00 01 0F", "80 78 00 01 37", "80 78 00 01 38", "80 78 00 01 00" };
    size_t n = 0u;
    unsigned k;

    scenario_channel = 0u;
    n += emit(&script[n], "00 A4 04 0C 0C A0000000871002FF49FF0589");
    for (k = 0u; k < 4u; k++) {
        n += emit(&script[n], asks[k]);
    }
    return n;
}

/*
 * The event list as a polling terminal takes it: the whole profile, the SET UP EVENT LIST it draws fetched
 * and answered, then the envelopes of the events and the timers the fuzz application asks for, among
 * other commands, so that the runtime's envelopes reach an application whatever else a script holds.
 */
static size_t event_scenario(uint8_t *script)
{
    static const char *const envelopes[] = {
        "80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00", "80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 10",
        "80 C2 00 00 0D D6 0B 99 01 0A 82 02 82 81 B8 02 81 05", "80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 01 A5 03 00 00 10",
        "80 C2 00 00 0E D7 0C 02 02 82 81 24 01 02 25 03 00 01 00", "80 F2 00 0C 00", "80 12 00 00 0B", "80 12 00 00 13",
    };
    size_t n = 0u;
    unsigned steps = 2u + rng() % 6u;
    unsigned k;

    scenario_channel = 0u;
    n += emit(&script[n], "80 10 00 00 27 FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001");
    n += emit(&script[n], "80 12 00 00 10");
    n += emit(&script[n], ((rng() & 7u) != 0u) ? "80 14 00 00 0C 81 03 01 05 00 82 02 82 81 83 01 00"
                                               : "80 14 00 00 0C 81 03 01 05 00 82 02 82 81 83 01 30");
    for (k = 0u; k < steps; k++) {
        n += emit(&script[n], envelopes[rng() % (sizeof(envelopes) / sizeof(envelopes[0]))]);
    }
    return n;
}

/*
 * The echo as a polling terminal drives it (tests/replay/echo_poll.trace): the profile, its list,
 * normal service, the OPEN CHANNEL fetched and answered, then the rest of an echo from answers of each step in
 * several forms (performed or not, the echo's channel or another, bytes or none), so that what the terminal
 * says reaches the echo's readers whatever else a script holds. Command number '00' in a TERMINAL RESPONSE
 * stands for any command (core/src/proactive.c), so the fuzz application's own commands do not put it out of step.
 */
/* A CRC 16 of TS 102 225 v19 clause 5.1.3.2, for the redundancy checks the generator writes. */
static uint16_t ota_crc16(const uint8_t *data, size_t len)
{
    uint16_t v = 0xFFFFu;
    size_t i;
    unsigned bit;

    for (i = 0u; i < len; i++) {
        v ^= data[i];
        for (bit = 0u; bit < 8u; bit++) {
            v = (uint16_t)((v & 1u) ? (v >> 1) ^ 0x8408u : v >> 1);
        }
    }
    return (uint16_t)(v ^ 0xFFFFu);
}

static void hex_text(char *text, size_t cap, const uint8_t *bytes, size_t len)
{
    size_t i;
    size_t n = 0u;

    text[0] = '\0';
    for (i = 0u; i < len && n + 3u < cap; i++) {
        n += (size_t)snprintf(text + n, cap - n, "%02X", bytes[i]);
    }
}

/*
 * The secured packets of SMS-PP as an OTA server sends them (TS 31.115 v19 clause 4.2): a TERMINAL PROFILE with or without
 * SEND SHORT MESSAGE, then envelopes whose packets open with the fuzz receiver's keys, of settings of every kind the
 * card tells apart, counters that rise or repeat, and the GET RESPONSE, FETCH and TERMINAL RESPONSE that would follow.
 */
/* Packets of the scenarios sent as segments of a concatenated message. */
static unsigned long ota_segmented;

/* The ENVELOPE (SMS-PP DOWNLOAD) of one SMS-DELIVER with this TP-UD (TS 31.111 v19.4 clause 7.1.1.2), as text into script. */
static size_t emit_sms(uint8_t *script, const uint8_t *ud, size_t ud_len)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    char text[2u * URDOS_COMMAND_MAX + 1u];
    size_t at = 0u;
    size_t tpdu_len = 1u + 6u + 2u + 7u + 1u + ud_len;

    apdu[at++] = 0x80u;
    apdu[at++] = 0xC2u;
    apdu[at++] = 0x00u;
    apdu[at++] = 0x00u;
    apdu[at++] = 0x00u;
    apdu[at++] = 0xD1u;
    if ((4u + 7u + 2u + tpdu_len + (tpdu_len >= 0x80u ? 1u : 0u)) >= 0x80u) {
        apdu[at++] = 0x81u;
    }
    apdu[at++] = (uint8_t)(4u + 7u + 2u + tpdu_len + (tpdu_len >= 0x80u ? 1u : 0u));
    memcpy(&apdu[at], "\x82\x02\x83\x81\x86\x05\x91\x51\x55\x10\x99\x8B", 12u);
    at += 12u;
    if (tpdu_len >= 0x80u) {
        apdu[at++] = 0x81u;
    }
    apdu[at++] = (uint8_t)tpdu_len;
    memcpy(&apdu[at], "\x40\x08\x91\x51\x55\x10\x00\x7F\xF6\x62\x11\x42\x21\x43\x00\x00", 16u);
    at += 16u;
    apdu[at++] = (uint8_t)ud_len;
    memcpy(&apdu[at], ud, ud_len);
    at += ud_len;
    apdu[4] = (uint8_t)(at - 5u);
    hex_text(text, sizeof(text), apdu, at);
    return emit(script, text);
}

/*
 * The packet's TP-UD after its '02 70 00' as segments of a concatenated message (TS 31.115 v19 clause 4.3): two or three,
 * in any order, now and then one twice, one left out, or one of another reference (choices 218 to 220).
 */
static size_t emit_segments(uint8_t *script, const uint8_t *body, size_t body_len)
{
    uint8_t ud[URDOS_OTA_SM_MAX];
    unsigned parts = 2u + rng() % 2u;
    size_t cuts[4];
    unsigned order[4] = { 0u, 1u, 2u, 3u };
    uint16_t ref = (uint16_t)rng();
    bool wide = rng() % 3u == 0u;
    size_t n = 0u;
    unsigned k;

    if (body_len < parts) {
        parts = 2u;
    }
    cuts[0] = 0u;
    cuts[parts] = body_len;
    for (k = 1u; k < parts; k++) {
        cuts[k] = cuts[k - 1u] + 1u + rng() % (body_len - cuts[k - 1u] - (parts - k));
    }
    for (k = parts - 1u; k > 0u; k--) {
        unsigned j = rng() % (k + 1u);
        unsigned t = order[k];

        order[k] = order[j];
        order[j] = t;
    }
    for (k = 0u; k < parts + ((rng() % 4u == 0u) ? 1u : 0u); k++) {
        unsigned seg = (k < parts) ? order[k] : order[0];
        size_t at = 1u;

        if (rng() % 8u == 0u) {
            /* One left out: the message stays incomplete. */
            continue;
        }
        if (wide) {
            ud[at++] = 0x08u;
            ud[at++] = 0x04u;
            ud[at++] = (uint8_t)(ref >> 8);
            ud[at++] = (uint8_t)ref;
        } else {
            ud[at++] = 0x00u;
            ud[at++] = 0x03u;
            ud[at++] = (uint8_t)((rng() % 10u == 0u) ? ref + 1u : ref);
        }
        ud[at++] = (uint8_t)parts;
        ud[at++] = (uint8_t)(seg + 1u);
        if (seg == 0u || rng() % 4u == 0u) {
            ud[at++] = 0x70u;
            ud[at++] = 0x00u;
        }
        ud[0] = (uint8_t)(at - 1u);
        memcpy(&ud[at], &body[cuts[seg]], cuts[seg + 1u] - cuts[seg]);
        at += cuts[seg + 1u] - cuts[seg];
        n += emit_sms(&script[n], ud, at);
    }
    return n;
}

static size_t ota_scenario(uint8_t *script, size_t room)
{
    static const uint8_t spi1s[] = { 0x16u, 0x16u, 0x16u, 0x12u, 0x1Eu, 0x06u, 0x01u, 0x00u, 0x17u, 0x11u };
    static const uint8_t spi2s[] = { 0x21u, 0x01u, 0x09u, 0x19u, 0x39u, 0x00u, 0x0Au, 0x05u, 0x29u };
    static const uint8_t versions[] = { 2u, 2u, 3u, 5u };
    uint8_t packet[200];
    char text[2u * URDOS_COMMAND_MAX + 1u];
    size_t n = 0u;
    unsigned steps = 1u + rng() % 4u;
    unsigned k;
    uint8_t counter = (uint8_t)(1u + rng() % 3u);

    scenario_channel = 0u;
    n += emit(&script[n], ((rng() % 4u) != 0u)
                              ? "80 10 00 00 27 FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001"
                              : "80 10 00 00 27 FFFFFFFDFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001");
    /* Room for a step: the envelope or its segments, and the FETCH and TERMINAL RESPONSE of up to four SMs. */
    for (k = 0u; k < steps && n + 5u * (URDOS_COMMAND_MAX + 2u) < room; k++) {
        uint8_t spi1 = pick(spi1s, sizeof(spi1s));
        uint8_t spi2 = pick(spi2s, sizeof(spi2s));
        uint8_t version = pick(versions, sizeof(versions));
        uint8_t kid = (uint8_t)(((unsigned)version << 4) | (((spi1 & 0x03u) == 0x01u) ? 0x01u : 0x02u));
        uint8_t kic = (uint8_t)(((unsigned)version << 4) | 0x02u);
        uint8_t key[32];
        uint8_t key_len;
        uint8_t cc_len = (version == 3u) ? 4u : 8u;
        size_t message_len = 1u + rng() % 40u;
        size_t sum_len = ((spi1 & 0x03u) == 0x02u) ? cc_len : ((spi1 & 0x03u) == 0x01u) ? 2u : 0u;
        size_t pad = ((spi1 & 0x04u) != 0u) ? (16u - (6u + sum_len + message_len) % 16u) % 16u : 0u;
        size_t secured_len = message_len + pad;
        size_t chl = 13u + sum_len;
        size_t cpl = 1u + chl + secured_len;
        size_t ud_len = 3u + 2u + cpl;
        uint8_t input[200];
        uint8_t mac[16];
        size_t i;
        size_t response_len;
        size_t long_answer = 0u;
        size_t answered;
        size_t sum2 = (((spi2 >> 2) & 0x03u) == 0x02u) ? cc_len : (((spi2 >> 2) & 0x03u) == 0x01u) ? 2u : 0u;

        /* CNTR: the next one, now and then the same again. */
        if ((rng() % 5u) != 0u) {
            counter++;
        }
        packet[0] = 0x02u;
        packet[1] = 0x70u;
        packet[2] = 0x00u;
        packet[3] = (uint8_t)(cpl >> 8);
        packet[4] = (uint8_t)cpl;
        packet[5] = (uint8_t)chl;
        packet[6] = spi1;
        packet[7] = spi2;
        packet[8] = kic;
        packet[9] = kid;
        memcpy(&packet[10], ota_tar, 3u);
        memset(&packet[13], 0, URDOS_OTA_COUNTER);
        packet[17] = counter;
        packet[18] = (uint8_t)pad;
        for (i = 0u; i < secured_len; i++) {
            packet[19u + sum_len + i] = (i < message_len) ? (uint8_t)rng() : 0u;
        }
        if ((rng() % 6u) == 0u) {
            /* An application message that asks the fuzz receiver for nothing in particular: its first octet 'AA'. */
            packet[19u + sum_len] = 0xAAu;
        } else if ((spi2 & 0x20u) != 0u && message_len >= 3u && (rng() % 3u) == 0u) {
            /* A long answer by SMS-SUBMIT, below every room the card gives it: a PoR over one to four SMs. */
            long_answer = (size_t)(100u + rng() % 300u);
            packet[19u + sum_len] = 0xADu;
            packet[20u + sum_len] = (uint8_t)(long_answer >> 8);
            packet[21u + sum_len] = (uint8_t)long_answer;
        }
        /* CPL to TAR, CNTR, PCNTR, the secured data: what the checksum covers. */
        memcpy(input, &packet[3], 10u);
        memcpy(&input[10], &packet[13], 6u);
        memcpy(&input[16], &packet[19u + sum_len], secured_len);
        if ((spi1 & 0x03u) == 0x02u) {
            ota_key(version, true, key, &key_len);
            (void)urdos_aes_cmac(key, key_len, input, 16u + secured_len, mac, cc_len);
            memcpy(&packet[19], mac, cc_len);
        } else if ((spi1 & 0x03u) == 0x01u) {
            uint16_t crc = ota_crc16(input, 16u + secured_len);

            packet[19] = (uint8_t)(crc >> 8);
            packet[20] = (uint8_t)crc;
        }
        if ((spi1 & 0x04u) != 0u) {
            ota_key(version, false, key, &key_len);
            (void)urdos_aes_cbc(key, key_len, false, &packet[13], 6u + sum_len + secured_len, &packet[13]);
        }
        /* The SMS-DELIVER and the envelope (TS 31.111 v19.4 clause 7.1.1.2), or its segments one time in four. */
        if (rng() % 4u == 0u) {
            ota_segmented++;
            n += emit_segments(&script[n], &packet[3], ud_len - 3u);
        } else {
            n += emit_sms(&script[n], packet, ud_len);
        }
        /* What a terminal does next: the acknowledgement by its length, or the SEND SHORT MESSAGEs, and their answers. */
        answered = (long_answer != 0u) ? long_answer : message_len;
        response_len = 16u + sum2 + answered;
        if ((spi2 & 0x10u) != 0u) {
            response_len += (16u - (7u + sum2 + answered) % 16u) % 16u;
        }
        if ((spi2 & 0x20u) == 0u) {
            snprintf(text, sizeof(text), "00 C0 00 00 %02X", (unsigned)(response_len & 0xFFu));
            n += emit(&script[n], text);
        } else {
            /* One SM up to 140 octets, else 132 and then 134 of what follows '02 71 00' (TS 31.115 v19 clause 4.5). */
            size_t left = (response_len <= URDOS_OTA_SM_MAX) ? response_len : response_len - 3u;
            bool first = true;

            while (left > 0u) {
                size_t ud = (response_len <= URDOS_OTA_SM_MAX) ? left : (first ? 8u : 6u) + ((left < (first ? 132u : 134u)) ? left : (first ? 132u : 134u));
                size_t sm = 2u + 6u + 3u + ud;
                size_t objects = 5u + 4u + 2u + 7u + ((sm >= 0x80u) ? 3u : 2u) + sm;

                left -= (response_len <= URDOS_OTA_SM_MAX) ? left : ud - (first ? 8u : 6u);
                first = false;
                snprintf(text, sizeof(text), "80 12 00 00 %02X", (unsigned)((objects + ((objects >= 0x80u) ? 3u : 2u)) & 0xFFu));
                n += emit(&script[n], text);
                n += emit(&script[n], ((rng() % 4u) != 0u) ? "80 14 00 00 0C 81 03 00 13 00 82 02 82 81 83 01 00"
                                                           : "80 14 00 00 0C 81 03 00 13 00 82 02 82 81 83 01 21");
            }
        }
    }
    return n;
}

static size_t echo_scenario(uint8_t *script, size_t room)
{
    static const char *const answers[] = {
        /* GET CHANNEL STATUS: the echo's channel with its link, without it, another channel before it. */
        "80 14 00 00 10 81 03 00 44 00 02 02 82 81 03 01 00 38 02 81 00",
        "80 14 00 00 10 81 03 00 44 00 02 02 82 81 03 01 00 38 02 01 00",
        "80 14 00 00 14 81 03 00 44 00 02 02 82 81 03 01 00 38 02 82 00 38 02 81 00",
        /* SEND DATA performed, and refused as the rig refuses it. */
        "80 14 00 00 0F 81 03 00 43 01 02 02 82 81 03 01 00 37 01 FF",
        "80 14 00 00 0D 81 03 00 43 01 02 02 82 81 03 02 3A 07",
        /* Data available, of the whole echo and of a part; Channel status, the link established and dropped. */
        "80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 40",
        "80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 10",
        "80 C2 00 00 0D D6 0B 19 01 0A 02 02 82 81 38 02 81 00",
        "80 C2 00 00 0D D6 0B 19 01 0A 02 02 82 81 38 02 01 05",
        /* RECEIVE DATA: nothing yet; the first 16 bytes with missing information and more to come; the same as all. */
        "80 14 00 00 0F 81 03 00 42 00 02 02 82 81 03 01 00 37 01 00",
        "80 14 00 00 21 81 03 00 42 00 02 02 82 81 03 01 02 36 10 45 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 37 01 30",
        "80 14 00 00 21 81 03 00 42 00 02 02 82 81 03 01 00 36 10 45 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 37 01 00",
        "80 14 00 00 0C 81 03 00 41 00 02 02 82 81 03 01 00",
        /* The FETCH of each of the echo's commands, and the rig's STATUS. */
        "80 12 00 00 0B", "80 12 00 00 4D", "80 12 00 00 0E", "80 12 00 00 24", "80 F2 00 0C 00",
    };
    size_t n = 0u;
    unsigned steps = 4u + rng() % 12u;
    unsigned k;

    scenario_channel = 0u;
    n += emit(&script[n], "80 10 00 00 27 FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001");
    n += emit(&script[n], "80 12 00 00 10");
    n += emit(&script[n], "80 14 00 00 0C 81 03 00 05 00 02 02 82 81 03 01 00");
    n += emit(&script[n], "80 C2 00 00 15 D6 13 19 01 03 02 02 82 81 9B 01 00 13 07 00 F1 10 00 01 00 01");
    n += emit(&script[n], "80 12 00 00 24");
    n += emit(&script[n], "80 14 00 00 1D 81 03 00 40 01 02 02 82 81 03 01 00 38 02 81 00 35 07 02 03 04 03 04 1F 02 39 02 03 E8");
    for (k = 0u; k < steps && n + URDOS_COMMAND_MAX + 2u < room; k++) {
        n += emit(&script[n], answers[rng() % (sizeof(answers) / sizeof(answers[0]))]);
    }
    return n;
}

/*
 * A proactive session as a terminal runs one: a TERMINAL PROFILE, a command put in the slot, then
 * other commands, the FETCH by the length '91 XX' gave (now and then by another), and a TERMINAL
 * RESPONSE of one of the forms TS 102 223 v18.3 clauses 6.8 and 6.10 have to tell apart.
 */
static size_t proactive_scenario(uint8_t *script, size_t room)
{
    static const uint8_t lengths[] = { 0x0B, 0x0F, 0x13, 0x9F };
    static const uint8_t types[][2] = { { 0x26, 0x00 }, { 0x05, 0x00 }, { 0x27, 0x00 }, { 0x43, 0x01 } };
    static const uint8_t generals[] = { 0x00, 0x00, 0x00, 0x01, 0x20, 0x21, 0x24, 0x30, 0x32, 0x3A, 0x15, 0x0A, 0x35, 0x14 };
    static const char *const others[] = { "80 F2 00 0C 00", "00 A4 00 0C 02 3F00", "00 A4 08 04 02 2F00", "00 C0 00 00 00",
                                          "00 B0 00 00 00", "80 10 00 00 04 FFFFFF7F",
                                          "80 10 00 00 27 FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001",
                                          "80 C2 00 00 0C D6 0A 99 01 03 82 02 82 81 9B 01 00",
                                          "80 C2 00 00 10 D6 0E 19 01 09 02 02 82 81 38 02 81 00 37 01 10",
                                          "80 C2 00 00 0E D7 0C 82 02 82 81 A4 01 01 A5 03 00 00 10" };
    char text[160];
    size_t n = 0u;
    unsigned seed = rng() % 4u;
    unsigned steps = 1u + rng() % 6u;
    unsigned k;

    scenario_channel = 0u;
    if ((rng() & 7u) != 0u) {
        n += emit(&script[n], "80 10 00 00 04 FFFFFF7F");
    }
    script[n++] = 0xFFu;
    script[n++] = (uint8_t)(0x02u | (seed << 2));
    for (k = 0u; k < steps && n + 2u * (URDOS_COMMAND_MAX + 2u) < room; k++) {
        switch (rng() % 4u) {
        case 0u:
            n += emit(&script[n], others[rng() % (sizeof(others) / sizeof(others[0]))]);
            break;
        case 1u: {
            unsigned le = lengths[seed];
            unsigned roll = rng() % 6u;

            le = (roll == 0u) ? 0u : (roll == 1u) ? le - 1u : (roll == 2u) ? le + 1u : le;
            snprintf(text, sizeof(text), "80 12 00 00 %02X", le & 0xFFu);
            n += emit(&script[n], text);
            break;
        }
        default: {
            unsigned number = ((rng() & 3u) == 0u) ? 0u : 1u + rng() % 2u;
            unsigned type = types[seed][0];
            unsigned qualifier = types[seed][1];
            unsigned general = generals[rng() % sizeof(generals)];

            /* The forms of a TERMINAL RESPONSE: well formed, without CR flags, short, with an unknown object with and
             * without CR, with a conditional object, with additional information, with a three-byte tag, cut. */
            switch (rng() % 9u) {
            case 0u:
                snprintf(text, sizeof(text), "80 14 00 00 0C 81 03 %02X %02X %02X 82 02 82 81 83 01 %02X", number, type, qualifier, general);
                break;
            case 1u:
                snprintf(text, sizeof(text), "80 14 00 00 0C 01 03 %02X %02X %02X 02 02 82 81 03 01 %02X", number, type, qualifier, general);
                break;
            case 2u:
                snprintf(text, sizeof(text), "80 14 00 00 08 81 03 %02X %02X %02X 83 01 %02X", number, type, qualifier, general);
                break;
            case 3u:
                snprintf(text, sizeof(text), "80 14 00 00 0B 81 03 %02X %02X %02X 83 01 %02X CC 01 00", number, type, qualifier, general);
                break;
            case 4u:
                snprintf(text, sizeof(text), "80 14 00 00 0B 81 03 %02X %02X %02X 83 01 %02X 4C 01 00", number, type, qualifier, general);
                break;
            case 5u:
                snprintf(text, sizeof(text), "80 14 00 00 0F 81 03 %02X %02X %02X 82 02 82 81 83 01 %02X B7 01 FF", number, type, qualifier, general);
                break;
            case 6u:
                snprintf(text, sizeof(text), "80 14 00 00 0D 81 03 %02X %02X %02X 82 02 82 81 83 02 %02X 07", number, type, qualifier, general);
                break;
            case 7u:
                snprintf(text, sizeof(text), "80 14 00 00 10 81 03 %02X %02X %02X 82 02 82 81 83 01 %02X 7F 80 01 00", number, type, qualifier, general);
                break;
            default:
                snprintf(text, sizeof(text), "80 14 00 00 07 81 03 %02X %02X %02X 83 %02X", number, type, qualifier, general);
                break;
            }
            n += emit(&script[n], text);
            break;
        }
        }
    }
    return n;
}

/*
 * Remote File Management (core/src/rfm.c): command sessions straight on the reference card, as an instance of the MF or
 * of the USIM under a random access domain, a compact or an automatic TAR and a random room for the answer, with scripts
 * of known commands, unknown ones, the expanded format's tags and its wrong lengths, cut and bent at random. Whatever it
 * runs, the answer fits its room and the session leaves no trace on what the terminal sees.
 */
static unsigned long rfm_sessions, rfm_compact, rfm_expanded, rfm_bad_format, rfm_truncated, rfm_updated, rfm_owed, rfm_files_changed;

/* Every live node's kind, size and records folded into one number: whether a session deleted or resized a file. */
static uint32_t node_table_digest(void)
{
    uint32_t h = 2166136261u;
    uint16_t i;

    for (i = 0u; i < card.fs->node_count; i++) {
        urdos_file_info info;

        if (urdos_fs_info(card.fs, (urdos_node)i, &info)) {
            h = (h ^ (uint32_t)(i + 1u)) * 16777619u;
            h = (h ^ (uint32_t)info.kind) * 16777619u;
            h = (h ^ info.size) * 16777619u;
            h = (h ^ (uint32_t)info.record_count) * 16777619u;
        }
    }
    return h;
}

/* A selection names live files only, and its record pointer is inside its EF. */
static bool selection_sound_in(const urdos_fs *fs, const urdos_selection *sel)
{
    urdos_file_info info;

    if (sel->df != URDOS_NODE_NONE && (!urdos_fs_info(fs, sel->df, &info) || !urdos_fs_is_directory(info.kind))) {
        return false;
    }
    if (sel->adf != URDOS_NODE_NONE && !urdos_fs_info(fs, sel->adf, &info)) {
        return false;
    }
    if (sel->ef == URDOS_NODE_NONE) {
        return true;
    }
    return urdos_fs_info(fs, sel->ef, &info) && sel->record <= info.record_count;
}

static bool selection_sound(const urdos_selection *sel)
{
    return selection_sound_in(card.fs, sel);
}

static size_t rfm_command(uint8_t *into)
{
    static const char *const known[] = {
        "00A4000C022FE2", "00A40004022F05", "00A4000C026F07", "00A4000C023F00", "00A4000C027FFF", "00A4000C026F3C",
        "00A40004026F4E", "00B000000A", "00B0000000", "00B2010400", "00B2010418", "00D6000002 7A7A", "00C0000000", "00C0000004",
        "00DC0104 18 61124F0CA0000000871002FF49FF05895004 5553494D FFFF", "0020000108 30303030FFFFFFFF", "00E0000002 6211",
        "80F2000000", "01A4000C022FE2", "A0A4000C022FE2", "00A404000CA0000000871002FF49FF0589", "00320000 03 000001",
        "0004000000", "0044000000", "0020000108 31313131FFFFFFFF", "0028000108 30303030FFFFFFFF",
        "0026000108 30303030FFFFFFFF", "002C000110 3131313131313131 30303030FFFFFFFF",
        "0024000110 30303030FFFFFFFF 30303030FFFFFFFF", "0020008108 39393939FFFFFFFF",
        /* CREATE, RESIZE and DELETE FILE in the MF, EF PL deleted, the ADF '7FFF' (never in a session). */
        "00E0000015 6213 82024121 83026F09 8A0105 8B032F0601 800105", "80D4000009 6207 83026F09 800110",
        "80D4000009 6207 83026F09 800102", "00E4000002 6F09", "00E4000002 2F05", "00E4000002 7FFF",
    };
    size_t n;

    if (rng() % 6u == 0u) {
        size_t i;

        n = 4u + rng() % 8u;
        for (i = 0u; i < n; i++) {
            into[i] = (uint8_t)rng();
        }
        return n;
    }
    return hex_bytes(known[rng() % (sizeof(known) / sizeof(known[0]))], into, 64u);
}

/* FNV-1a over octets: the digest of what a script or a session plays, for --list. */
static uint32_t digest(uint32_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i;

    for (i = 0u; i < len; i++) {
        h = (h ^ p[i]) * 16777619u;
    }
    return h;
}

/* An RFM session that only draws its numbers (a session of a run before the part that plays), or draws and lists them. */
static bool rfm_dry;
static bool rfm_list;
static unsigned long rfm_listed;

static void rfm_session(void)
{
    static const uint8_t usim[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    static const uint8_t tars[][3] = { { 0xB0, 0x00, 0x00 }, { 0xB0, 0x01, 0x20 }, { 0xB0, 0x01, 0x40 }, { 0x12, 0x34, 0x56 } };
    urdos_rfm instance;
    urdos_access_domain *domains[4];
    uint8_t script[512];
    uint8_t answer[160];
    uint16_t answer_len = 0xFFFFu;
    /* A room for the answer: one in four small, where the data is cut. */
    uint16_t cap = (uint16_t)((rng() % 4u == 0u) ? rng() % 16u : rng() % 125u);
    size_t len = 0u;
    unsigned d;
    unsigned k;
    urdos_selection before = card.sel;
    uint8_t channel = card.channel;
    urdos_selection slot = card.channels[channel];
    uint8_t pins[sizeof(card.pin_verified)];
    uint32_t tables_before;
    bool changed;
    const uint8_t *tar;

    memcpy(pins, card.pin_verified, sizeof(pins));
    memset(&instance, 0, sizeof(instance));
    instance.aid_len = 9u;
    if (rng() % 2u == 0u) {
        memcpy(instance.adf_aid, usim, sizeof(usim));
        instance.adf_aid_len = sizeof(usim);
    }
    domains[0] = &instance.uicc_access;
    domains[1] = &instance.adf_access;
    domains[2] = &instance.uicc_admin;
    domains[3] = &instance.adf_admin;
    for (d = 0u; d < 4u; d++) {
        unsigned kind = rng() % 5u;

        domains[d]->len = (kind == 4u) ? (uint8_t)(rng() % 6u) : ((kind == 2u) ? 4u : 1u);
        if (domains[d]->len > URDOS_ACCESS_DOMAIN_MAX) {
            domains[d]->len = URDOS_ACCESS_DOMAIN_MAX;
        }
        domains[d]->value[0] = (kind == 0u || kind == 3u) ? 0x00u : (kind == 1u) ? 0xFFu : (kind == 2u) ? 0x02u : (uint8_t)rng();
        domains[d]->value[1] = (uint8_t)rng();
        domains[d]->value[2] = (uint8_t)rng();
        domains[d]->value[3] = (uint8_t)rng();
    }
    if (rng() % 8u == 0u) {
        /*
         * A file's life in the MF under full administrative access, half the time with the terminal on that file
         * first, its record pointer set when the file has records: what the session does to it, the terminal gets back.
         */
        static const char *const lives[] = {
            "00E0000015 6213 82024121 83026F09 8A0105 8B032F0601 800105", "00E0000017 6215 820442210004 83026F09 8A0105 8B032F0601 80010C",
            "80D4000009 6207 83026F09 800110", "80D4000009 6207 83026F09 800104", "80D4000009 6207 83026F09 800100",
            "00E4000002 6F09", "00A4000C026F09", "00B0000000", "00B2010400",
        };
        unsigned commands = 2u + rng() % 5u;

        instance.uicc_access.len = 1u;
        instance.uicc_access.value[0] = 0x00u;
        instance.uicc_admin.len = 1u;
        instance.uicc_admin.value[0] = 0x00u;
        for (k = 0u; k < commands && len + 64u < sizeof(script); k++) {
            len += hex_bytes(lives[rng() % (sizeof(lives) / sizeof(lives[0]))], &script[len], sizeof(script) - len);
        }
        if (rng() % 2u == 0u && card.channel == 0u && !rfm_dry && !rfm_list) {
            (void)run_hex("00A4000C023F00");
            if (run_hex("00A4000C026F09") == 0x9000u) {
                (void)run_hex("00B2000204");
            }
            before = card.sel;
            slot = card.channels[channel];
            memcpy(pins, card.pin_verified, sizeof(pins));
        }
    } else if (rng() % 4u == 0u) {
        /* A script that reads: EF ICCID selected and all of it read, under full access, in either format. */
        static const char *const reads[] = { "00A4000C022FE2 00B0000000", "AA10 2207 00A4000C022FE2 2205 00B0000000",
                                             "AE80 2207 00A4000C022FE2 2205 00B0000000 0000" };

        instance.uicc_access.len = 1u;
        instance.uicc_access.value[0] = 0x00u;
        len = hex_bytes(reads[rng() % 3u], script, sizeof(script));
    } else if (rng() % 2u == 0u) {
        unsigned commands = 1u + rng() % 6u;

        for (k = 0u; k < commands && len + 64u < sizeof(script); k++) {
            len += rfm_command(&script[len]);
        }
    } else {
        bool indefinite = rng() % 3u == 0u;
        size_t at = indefinite ? 2u : 2u;
        unsigned tlvs = 1u + rng() % 5u;

        script[0] = indefinite ? 0xAEu : 0xAAu;
        for (k = 0u; k < tlvs && at + 70u < sizeof(script); k++) {
            unsigned kind = rng() % 10u;

            if (kind == 5u) {
                /* An Immediate or Error Action whole: a proactive command's objects, a record of EF.RMA, an indication. */
                static const char *const actions[] = {
                    "810E 8103012180 82028102 8D03044869", "810C 8103012000 82028103 8E0101", "8109 8103010104 82028182",
                    "8110 8103010101 82028182 9205013F002F05", "820E 8103012180 82028102 8D03044869",
                    "820C 8103012000 82028103 8E0101", "8109 8103010104 82028182", "810101", "810102", "810103", "810109",
                    "810181", "810182", "820101", "820103", "8200", "8109 8103011300 82028183",
                };

                at += hex_bytes(actions[rng() % (sizeof(actions) / sizeof(actions[0]))], &script[at], sizeof(script) - at);
            } else if (kind < 6u) {
                size_t n = rfm_command(&script[at + 2u]);

                if (rng() % 3u == 0u) {
                    script[at + 2u + n++] = (uint8_t)(rng() % 3u == 0u ? 0u : rng() % 24u);
                }
                script[at] = 0x22u;
                script[at + 1u] = (uint8_t)n;
                at += 2u + n;
            } else {
                static const uint8_t tags[] = { 0x81u, 0x82u, 0x83u, 0xA2u, 0x23u, 0x90u };

                script[at] = (kind == 9u) ? (uint8_t)rng() : tags[rng() % sizeof(tags)];
                script[at + 1u] = (uint8_t)(rng() % 3u);
                script[at + 2u] = (uint8_t)rng();
                script[at + 3u] = (uint8_t)rng();
                at += 2u + script[at + 1u];
            }
        }
        if (indefinite) {
            script[1] = 0x80u;
            if (rng() % 4u != 0u) {
                script[at++] = 0x00u;
                script[at++] = 0x00u;
            }
        } else {
            script[1] = (uint8_t)(at - 2u);
            if (rng() % 6u == 0u) {
                script[1] = (uint8_t)(script[1] + 1u + rng() % 3u);
            }
        }
        len = at;
    }
    /* Cut it, or bend an octet of it. */
    if (len > 0u && rng() % 5u == 0u) {
        len = rng() % len;
    }
    if (len > 0u && rng() % 4u == 0u) {
        script[rng() % len] ^= (uint8_t)(1u << (rng() % 8u));
    }
    /* Half the sessions with every action of Tables 5.5 and 5.9 issued (the build's default), half with REFRESH alone. */
    urdos_rfm_actions_issued = (rng() % 2u == 0u) ? URDOS_RFM_ISSUE_ALL : URDOS_RFM_ISSUE_REFRESH;
    tar = tars[rng() % 4u];
    if (rfm_dry || rfm_list) {
        if (rfm_list && !rfm_dry) {
            uint32_t h = digest(2166136261u, &instance, sizeof(instance));

            h = digest(h, script, len);
            h = digest(h, &cap, sizeof(cap));
            h = digest(h, &urdos_rfm_actions_issued, sizeof(urdos_rfm_actions_issued));
            printf("rfm %lu %08lX\n", rfm_listed++, (unsigned long)digest(h, tar, 3u));
        }
        urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
        return;
    }
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
    tables_before = node_table_digest();
    urdos_rfm_run(&card, &instance, tar, script, (uint16_t)len, answer, cap, &answer_len);
    rfm_sessions++;
    changed = node_table_digest() != tables_before;
    rfm_files_changed += changed ? 1u : 0u;
    /* What the session left owed: within the list, and only what the build issues. */
    for (k = 0u; k < card.ota.owed_count && k < URDOS_OTA_OWED_MAX; k++) {
        const urdos_ota_action *a = &card.owed[k];

        if (!urdos_rfm_action_allowed(a->type, a->qualifier, true) && !urdos_rfm_action_allowed(a->type, a->qualifier, false)) {
            urdos_test_failures++;
            printf("FAILED an RFM session owed a command its build does not issue: %02X %02X (session %lu)\n", a->type, a->qualifier,
                   rfm_sessions);
        }
    }
    rfm_owed += card.ota.owed_count;
    if (card.ota.owed_count > URDOS_OTA_OWED_MAX) {
        urdos_test_failures++;
        printf("FAILED an RFM session owed %u commands (session %lu)\n", card.ota.owed_count, rfm_sessions);
    }
    card.ota.owed_count = 0u;
    card.ota.owed_head = 0u;
    urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;
    /* The terminal's PIN states as they were, but for a PIN the session blocked (TS 102 221 v18.4 clause 11.1.9.1.1). */
    for (k = 0u; k < URDOS_PIN_SLOTS; k++) {
        urdos_pin_info info;
        bool was = (pins[k / 8u] & (1u << (k % 8u))) != 0u;
        bool is = urdos_pin_is_verified(&card, (urdos_pin)k);

        if (is != was && (is || !urdos_fs_pin_info(card.fs, (urdos_pin)k, &info) || info.tries_left != 0u)) {
            urdos_test_failures++;
            printf("FAILED an RFM session changed the terminal's verification of PIN slot %u (session %lu)\n", (unsigned)k, rfm_sessions);
        }
    }
    /*
     * Nothing of the terminal's changes, unless the session deleted or resized a file (the node table's digest
     * moved): then what the terminal holds names files that are there, its record pointer inside its EF.
     */
    if (answer_len > cap || card.rfm != NULL || card.channel != channel || card.pending_len != 0u ||
        (!changed && (memcmp(&card.sel, &before, sizeof(before)) != 0 || memcmp(&card.channels[channel], &slot, sizeof(slot)) != 0)) ||
        (changed && (!selection_sound(&card.sel) || !selection_sound(&card.channels[channel])))) {
        urdos_test_failures++;
        printf("FAILED an RFM session overran its answer or left a trace on the terminal's state (session %lu)\n", rfm_sessions);
        return;
    }
    /* Every holder of a node again, after a session that made, deleted or resized a file. */
    if (changed) {
        walk_tables = true;
        invariants();
    }
    if (answer_len > 0u && (answer[0] == 0xABu || answer[0] == 0xAFu)) {
        uint16_t i;

        rfm_expanded++;
        for (i = 0u; i + 2u < answer_len; i++) {
            if (answer[i] == 0x90u && answer[i + 1u] == 0x01u) {
                rfm_bad_format++;
                break;
            }
        }
    } else if (answer_len >= 3u) {
        rfm_compact++;
        if (answer[1] == 0x90u && answer[2] == 0x00u && len >= 2u && script[1] == 0xD6u) {
            rfm_updated++;
        }
    }
    for (k = 0u; k + 1u < answer_len; k++) {
        if (answer[k] == 0x62u && answer[k + 1u] == 0xF1u) {
            rfm_truncated++;
            break;
        }
    }
}

int main(int argc, char **argv)
{
    static uint8_t script[32768];
    unsigned long scripts = (argc > 1) ? strtoul(argv[1], NULL, 10) : 400u;
    unsigned long s;
    unsigned long from = 0u;
    unsigned long to = scripts;
    unsigned long played = 0u;
    bool list = false;
    int first_file = 2;

    /* The part of the run this process plays (--range), or the list of what it would play (--list). */
    while (first_file < argc && strncmp(argv[first_file], "--", 2u) == 0) {
        if (strcmp(argv[first_file], "--range") == 0 && first_file + 2 < argc) {
            from = strtoul(argv[first_file + 1], NULL, 10);
            to = strtoul(argv[first_file + 2], NULL, 10);
            first_file += 3;
        } else if (strcmp(argv[first_file], "--list") == 0) {
            list = true;
            first_file++;
        } else {
            printf("unknown option %s: urdos-fuzz COUNT [--range FROM TO] [--list] [FILE...]\n", argv[first_file]);
            return 2;
        }
    }
    if (from > to || to > scripts || from % 16u != 0u || (to % 16u != 0u && to != scripts)) {
        printf("the range %lu to %lu is not a part of a run of %lu: FROM and TO multiples of 16 (TO may be the count), FROM <= TO\n",
               from, to, scripts);
        return 2;
    }
    rfm_list = list;
    one_input_count = from;

    /* Files given on the command line after the count are run as they are: a corpus, or a finding to reproduce. */
    if (argc > first_file) {
        int i;

        for (i = first_file; i < argc; i++) {
            FILE *f = fopen(argv[i], "rb");
            size_t n;

            if (f == NULL) {
                printf("cannot open %s\n", argv[i]);
                return 2;
            }
            n = fread(script, 1u, sizeof(script), f);
            fclose(f);
            if (getenv("URDOS_FUZZ_COMPARE") != NULL) {
                /* The file on the buffer and on each storage, the first answer that differs named with the commands before it. */
                static const test_backing backings[] = { TEST_ON_STORE_PAGE, TEST_ON_STORE_SECTOR, TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
                unsigned b;

                keep_answers = true;
                for (b = 0u; b < sizeof(backings) / sizeof(backings[0]); b++) {
                    unsigned c;

                    kept_count[0] = kept_count[1] = 0u;
                    kept_side = 0u;
                    (void)play(script, n, TEST_ON_BUFFER);
                    kept_side = 1u;
                    (void)play(script, n, backings[b]);
                    for (c = 0u; c < kept_count[0] && c < kept_count[1]; c++) {
                        if (kept[0][c].out_len != kept[1][c].out_len || memcmp(kept[0][c].out, kept[1][c].out, kept[0][c].out_len) != 0) {
                            unsigned j;
                            size_t x;

                            printf("%s: command %u differs\n", test_backing_name(backings[b]), c);
                            for (j = (c > 8u) ? c - 8u : 0u; j <= c; j++) {
                                printf("  %u:", j);
                                for (x = 0u; x < kept[0][j].len && x < 40u; x++) {
                                    printf("%02X", script[kept[0][j].at + x]);
                                }
                                printf("\n    buffer:");
                                for (x = 0u; x < kept[0][j].out_len && x < 40u; x++) {
                                    printf("%02X", kept[0][j].out[x]);
                                }
                                printf("\n    store: ");
                                for (x = 0u; x < kept[1][j].out_len && x < 40u; x++) {
                                    printf("%02X", kept[1][j].out[x]);
                                }
                                printf("\n");
                            }
                            break;
                        }
                    }
                }
                keep_answers = false;
                continue;
            }
            (void)LLVMFuzzerTestOneInput(script, n);
        }
    }
    for (s = 0u; s < scripts && urdos_test_failures == 0; s++) {
        size_t n = 0u;
        unsigned k;
        unsigned count = 20u + rng() % 120u;

        for (k = 0u; k < count && n + 8u * (URDOS_COMMAND_MAX + 2u) < sizeof(script); k++) {
            if ((rng() % 50u) == 0u) {
                script[n++] = 0xFFu;
                script[n++] = (uint8_t)rng();
                continue;
            }
            if ((rng() % 12u) == 0u) {
                n += proactive_scenario(&script[n], sizeof(script) - n);
            } else if ((rng() % 16u) == 0u) {
                n += identity_scenario(&script[n]);
            } else if ((rng() % 16u) == 0u) {
                n += event_scenario(&script[n]);
            } else if ((rng() % 16u) == 0u) {
                n += echo_scenario(&script[n], sizeof(script) - n);
            } else if ((rng() % 16u) == 0u) {
                n += ota_scenario(&script[n], sizeof(script) - n);
            } else if ((rng() % 16u) == 0u) {
                n += admin_scenario(&script[n], sizeof(script) - n);
            } else if ((rng() % 16u) == 0u) {
                n += domain_scenario(&script[n], sizeof(script) - n);
            } else if ((rng() % 3u) != 0u) {
                n += scenario(&script[n], sizeof(script) - n);
            } else {
                size_t len = command(&script[n + 1u]);

                script[n] = (uint8_t)len;
                n += 1u + len;
            }
        }
        if (s < from || s >= to) {
            continue;
        }
        if (list) {
            printf("script %lu %08lX\n", s, (unsigned long)digest(2166136261u, script, n));
            continue;
        }
        played++;
        (void)LLVMFuzzerTestOneInput(script, n);
        /* A script that failed is kept where URDOS_FUZZ_FINDING names, to be run again as a file (the arguments above). */
        if (urdos_test_failures != 0 && getenv("URDOS_FUZZ_FINDING") != NULL) {
            FILE *f = fopen(getenv("URDOS_FUZZ_FINDING"), "wb");

            if (f != NULL) {
                (void)fwrite(script, 1u, n, f);
                fclose(f);
            }
        }
    }
    /* One RFM session for each script, on a card that is new every sixteen. */
    rfm_listed = 0u;
    for (s = 0u; s < scripts && urdos_test_failures == 0; s++) {
        if (s < from || s >= to) {
            rfm_dry = true;
            rfm_session();
            rfm_dry = false;
            continue;
        }
        if (list) {
            rfm_listed = s;
            rfm_session();
            continue;
        }
        if (s % 16u == 0u) {
            fresh();
            /* The default image: the invariants hold the card to its keys, not to the last script's image. */
            played_image = 0u;
        }
        rfm_session();
    }
    {
        unsigned long e;

        /*
         * One eUICC script for each sixteen: on both slice geometries with a second profile, the two answering alike.
         * A card on a buffer is no eUICC, so these are not held to it.
         */
        for (e = 0u; e < scripts / 16u && urdos_test_failures == 0; e++) {
            size_t n = 0u;
            unsigned k;
            unsigned count = 4u + rng() % 12u;
            uint32_t page;

            for (k = 0u; k < count && n + 16u * (URDOS_COMMAND_MAX + 2u) < sizeof(script); k++) {
                if ((rng() % 4u) == 0u) {
                    size_t len = command(&script[n + 1u]);

                    script[n] = (uint8_t)len;
                    n += 1u + len;
                } else {
                    n += euicc_scenario(&script[n], sizeof(script) - n);
                }
            }
            if (e * 16u < from || e * 16u >= to) {
                continue;
            }
            if (list) {
                printf("euicc %lu %08lX\n", e, (unsigned long)digest(2166136261u, script, n));
                continue;
            }
            forced_image = TEST_IMAGE_SECOND_PROFILE;
            keep_answers = true;
            kept_count[0] = kept_count[1] = 0u;
            kept_side = 0u;
            page = play(script, n, TEST_ON_SLICE_PAGE);
            kept_side = 1u;
            if (play(script, n, TEST_ON_SLICE_SECTOR) != page) {
                unsigned i;
                size_t b;

                urdos_test_failures++;
                printf("FAILED eUICC script %lu: the two geometries of the store answer differently\n", (unsigned long)e);
                for (i = 0u; i < kept_count[0] && i < kept_count[1]; i++) {
                    if (kept[0][i].state != kept[1][i].state || kept[0][i].out_len != kept[1][i].out_len ||
                        memcmp(kept[0][i].out, kept[1][i].out, kept[0][i].out_len) != 0) {
                        unsigned j;

                        for (j = (i > 6u) ? i - 6u : 0u; j < i; j++) {
                            printf("  before, command %u:", j);
                            for (b = 0u; b < kept[0][j].len && b < 24u; b++) {
                                printf(" %02X", script[kept[0][j].at + b]);
                            }
                            printf("  ->");
                            for (b = 0u; b < kept[0][j].out_len && b < 12u; b++) {
                                printf(" %02X", kept[0][j].out[b]);
                            }
                            printf("\n");
                        }
                        printf("  state %s\n", (kept[0][i].state != kept[1][i].state) ? "differs" : "the same");
                        printf("  command %u:", i);
                        for (b = 0u; b < kept[0][i].len; b++) {
                            printf(" %02X", script[kept[0][i].at + b]);
                        }
                        printf("\n  page:  ");
                        for (b = 0u; b < kept[0][i].out_len; b++) {
                            printf(" %02X", kept[0][i].out[b]);
                        }
                        printf("\n  sector:");
                        for (b = 0u; b < kept[1][i].out_len; b++) {
                            printf(" %02X", kept[1][i].out[b]);
                        }
                        printf("\n");
                        break;
                    }
                }
            }
            keep_answers = false;
            forced_image = 0u;
            euicc_scripts++;
        }
    }
#if URDOS_MEP_ENABLED_MAX > 1u
    {
        unsigned long e;

        /*
         * One script for each thirty-two on a card of two eSIM Ports, MEP-B agreed, its eUICC
         * scenarios each on a port the generator draws ('0xFE <port>' before it), on both slice
         * geometries answering alike. Drawn after the scripts above, which stay as they were.
         */
        for (e = 0u; e < scripts / 32u && urdos_test_failures == 0; e++) {
            size_t n = 0u;
            unsigned k;
            unsigned count = 4u + rng() % 12u;
            uint32_t page;

            for (k = 0u; k < count && n + 2u + 16u * (URDOS_COMMAND_MAX + 2u) < sizeof(script); k++) {
                script[n++] = 0xFEu;
                script[n++] = (uint8_t)(rng() % 2u);
                n += euicc_scenario(&script[n], sizeof(script) - n);
            }
            if (e * 32u < from || e * 32u >= to) {
                continue;
            }
            if (list) {
                printf("mep %lu %08lX\n", e, (unsigned long)digest(2166136261u, script, n));
                continue;
            }
            forced_image = TEST_IMAGE_SECOND_PROFILE;
            mep_play = true;
            page = play(script, n, TEST_ON_SLICE_PAGE);
            if (play(script, n, TEST_ON_SLICE_SECTOR) != page) {
                urdos_test_failures++;
                printf("FAILED MEP script %lu: the two geometries of the store answer differently\n", (unsigned long)e);
            }
            mep_play = false;
            forced_image = 0u;
            mep_scripts++;
            if (mep_card1.powered) {
                urdos_card_power_off(&mep_card1);
            }
        }
    }
#endif
    if (list) {
        return 0;
    }
    {
        unsigned distinct = 0u;
        unsigned i;

        for (i = 0u; i < 65536u; i++) {
            distinct += seen[i];
        }
        printf("fuzz: %lu scripts, %lu of them also on the store in both geometries (%lu runs with its pages ciphered), %lu commands, "
               "%lu answers with data, %u different status words, %d checks, %d failed\n",
               played, on_store, on_ciphered_store, commands_run, with_data, distinct, urdos_test_checks, urdos_test_failures);
        printf("fuzz, channels: %lu commands taken on a channel other than the basic one, up to %u channels open at once, "
               "%lu commands with an extended channel open, %lu answers '69 85'\n",
               on_other_channels, most_open, extended_open, held_elsewhere);
        if (scripts >= 400u && on_ciphered_store == 0u) {
            printf("FAILED the generator no longer runs the store with its pages ciphered\n");
            return 1;
        }
        printf("fuzz, security domains: %lu commands with a domain selected, %lu INITIALIZE UPDATEs that began a session\n", domain_selected,
               domain_initiated);
        if (scripts >= 400u && (domain_selected == 0u || domain_initiated == 0u)) {
            printf("FAILED the generator no longer reaches the profile's security domains\n");
            return 1;
        }
        printf("fuzz, eUICC: %lu scripts on both slice geometries with two profiles; %lu state functions answered, %lu deletions, "
               "%lu REFRESH fetched, %lu times the card's file system changed\n",
               euicc_scripts, euicc_answered, euicc_deleted, euicc_refreshes, euicc_switches);
        if (scripts >= 400u && (euicc_scripts == 0u || euicc_answered == 0u || euicc_switches == 0u || euicc_deleted == 0u || euicc_refreshes == 0u)) {
            printf("FAILED the generator no longer reaches the eUICC's state functions\n");
            return 1;
        }
        printf("fuzz, MEP: %lu scripts on two eSIM Ports, %lu commands on port 1, %lu times two profiles enabled after a command\n", mep_scripts,
               mep_on_port1, mep_two_enabled);
        /*
         * Two Enabled Profiles are asked of 100 MEP scripts or more (each part of the gate's 20000 scripts
         * has 156 or 157): a script reaches them or not as a whole, and the 62 of a run of 2000 reached none.
         */
        if (URDOS_MEP_ENABLED_MAX > 1u && scripts >= 400u &&
            (mep_scripts < (to - from) / 40u || mep_on_port1 == 0u || (mep_scripts >= 100u && mep_two_enabled == 0u))) {
            printf("FAILED the generator no longer reaches two Enabled Profiles on two eSIM Ports\n");
            return 1;
        }
        if (scripts >= 400u && (on_other_channels < commands_run / 50u || most_open < 4u || extended_open == 0u || held_elsewhere == 0u)) {
            printf("FAILED the generator no longer reaches the logical channels\n");
            return 1;
        }
        printf("fuzz, algorithms: %lu scripts on an image with Milenage (its algorithm judged %lu tokens), %lu on one with Tuak (%lu); "
               "%lu challenges given\n",
               on_milenage, judged_milenage, on_tuak, judged_tuak, challenges);
        printf("fuzz, identities: %lu scripts on an image whose USIM computes its identity; %lu identities given under the null scheme, "
               "%lu under profile A, %lu under profile B\n",
               on_suci, identities[0], identities[1], identities[2]);
        printf("fuzz, data objects: %lu scripts on an image with BER-TLV EFs; %lu RETRIEVE DATA and %lu SET DATA answered without an error; "
               "%lu tag pointers held to their invariant\n",
               on_bertlv, retrieved, set_data, pointers_seen);
        if (scripts >= 400u && (on_bertlv == 0u || retrieved == 0u || set_data == 0u || pointers_seen == 0u)) {
            printf("FAILED the generator no longer reaches RETRIEVE DATA and SET DATA\n");
            urdos_test_failures++;
        }
        if (scripts >= 400u && (on_suci == 0u || identities[0] == 0u || identities[1] == 0u || identities[2] == 0u)) {
            printf("FAILED the generator no longer reaches GET IDENTITY\n");
            return 1;
        }
        if (scripts >= 400u && (on_milenage == 0u || on_tuak == 0u || judged_milenage == 0u || judged_tuak == 0u || challenges == 0u)) {
            printf("FAILED the generator no longer reaches Milenage and Tuak\n");
            return 1;
        }
        printf("fuzz, proactive session: %lu commands put in the slot, %lu answers announcing one, %lu fetched, %lu TERMINAL RESPONSE "
               "read, %lu refused; the application: %lu events and %lu timers reached it, %lu outcomes, %lu BIP commands; the echo: "
               "past its OPEN CHANNEL in %lu scripts, %lu verdicts\n",
               proactive_seeded, proactive_announced, proactive_fetched, proactive_answered, proactive_refused, fuzz_app.reached_events,
               fuzz_app.reached_timers, fuzz_app.outcomes, fuzz_app.bip_issued, fuzz_app.echo_past_open, fuzz_app.echo_verdicts);
        if (scripts >= 400u && (proactive_seeded == 0u || proactive_announced == 0u || proactive_fetched == 0u || proactive_answered == 0u
                                || proactive_refused == 0u || fuzz_app.reached_events == 0u || fuzz_app.reached_timers == 0u
                                || fuzz_app.outcomes == 0u || fuzz_app.bip_issued == 0u || fuzz_app.echo_past_open == 0u)) {
            printf("FAILED the generator no longer reaches the proactive session\n");
            return 1;
        }
        printf("fuzz, secured packets: %lu SMS-PP downloads, %lu packets processed, %lu Proofs of Receipt in the acknowledgement, "
               "%lu by SEND SHORT MESSAGE, %lu packets refused with a status\n",
               ota_envelopes, ota_processed, ota_acknowledged, ota_submitted, ota_refused);
        printf("fuzz, files: %lu CREATE FILE, %lu DELETE FILE and %lu RESIZE FILE done\n", admin_done[0], admin_done[1], admin_done[2]);
        if (scripts >= 400u && (admin_done[0] == 0u || admin_done[1] == 0u || admin_done[2] == 0u)) {
            printf("FAILED the generator no longer reaches CREATE FILE, DELETE FILE and RESIZE FILE\n");
            return 1;
        }
        printf("fuzz, concatenated messages: %lu packets sent as segments, %lu Proofs of Receipt over more than one SM, %lu of "
               "them out to their last SM\n", ota_segmented, ota_por_concatenated, ota_por_concatenated_out);
        if (scripts >= 400u && (ota_envelopes == 0u || ota_processed == 0u || ota_acknowledged == 0u || ota_submitted == 0u
                                || ota_refused == 0u || ota_segmented == 0u || ota_por_concatenated == 0u
                                || ota_por_concatenated_out == 0u)) {
            printf("FAILED the generator no longer reaches the secured packets\n");
            return 1;
        }
        printf("fuzz, remote file management: %lu sessions, %lu answered in the compact format and %lu in the expanded (%lu with a "
               "Bad format TLV), %lu with data cut at '62 F1', %lu proactive commands owed, %lu that made, deleted or resized a "
               "file\n",
               rfm_sessions, rfm_compact, rfm_expanded, rfm_bad_format, rfm_truncated, rfm_owed, rfm_files_changed);
        if (scripts >= 400u && (rfm_compact == 0u || rfm_expanded == 0u || rfm_bad_format == 0u || rfm_truncated == 0u || rfm_owed == 0u ||
                                rfm_files_changed == 0u)) {
            printf("FAILED the generator no longer reaches remote file management\n");
            return 1;
        }
        /* A run that never read anything, or saw only a handful of outcomes, tested nothing. */
        if (scripts >= 400u && (with_data < commands_run / 50u || distinct < 25u)) {
            printf("FAILED the generator no longer reaches the card's code\n");
            return 1;
        }
    }
    return urdos_test_failures == 0 ? 0 : 1;
}

#endif
