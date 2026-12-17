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
 * UrdOS: INSTALL [for load] and LOAD of a security domain, written once against urdos_sd_call for both
 * transports, an SCP03 session on a logical channel and a RAM script over SCP80 (TS 102 226 v19 Table 8.1, clause
 * 8.2.1.3 and 8.2.1.4, pages 23, 24 and 32), into the package area of the owner the domain belongs to: the enabled
 * profile's for a profile's domain, the ISD-A's for the ISD-A (the runtime's registry).
 *
 * The process is GlobalPlatform Card Specification v2.4 ("GPCS") clause 9.3.5 (pages 108 to 111) in its order, the
 * commands its clauses 11.5 (pages 188 to 200) and 11.6 (pages 201 to 203), the status words the Common Implementation
 * Configuration v2.1 ("CIC") gives in clauses 5.8.2, 5.8.3 (pages 50 to 53) and 5.9 (pages 64 and 65). The Load File's
 * blocks are kept in the owner's package area as they come (urdos_applet_rt_load_file_keep), so a command commits what it
 * brought; the context that says how far the load is stays in RAM (urdos/sd_load.h). The last LOAD hashes the Load File
 * Data Block (SHA-256, UICC Configuration v2.0 clause 3.1.7, page 16), links it through the registry and the card's
 * linker and walk, makes its static field image in the owner's heap and gives the room it was kept in back.
 *
 * Every refusal of a LOAD ends the load and gives back what it kept, in the transaction of that command: "Any error
 * returned by this command indicates that the load sequence has failed i.e. the load process is aborted and the content
 * of the card is not altered in any way (no trace of the load process remains)" (CIC v2.1 clause 5.9.2, page 64).
 *
 * DAP Blocks ('E2') verified as they come and DAP and Mandated DAP Verification held at the Load File
 * Data Block (core/src/dap.c); the Ciphered Load File Data Block ('D3', 'D4') deciphered as it comes
 * under the Ciphered Load File Data Block privilege; the hash of SHA-384 and SHA-512 besides SHA-256
 * (UICCC-06). INSTALL's other roles are core/src/sd_install.c's, which hands [for load] here.
 */
#include <string.h>

#include "urdos/elf_upgrade.h"
#include "ara_card.h"
#include "dap.h"
#include "sd_load.h"
#include "token.h"
#include "sd_metadata.h"
#include "urdos/mask.h"
#include "urdos/package.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/scp03.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"

/* GPCS v2.4 clause 11.5.2.2 (page 189): '00' no information; '01' and '03' the combined process, which is not built. */
#define P2_NO_INFORMATION 0x00u
/* Table 11-57 (page 201): b8 the last block; b7 to b1 RFU, "should not be checked by card implementations" (CIC v2.1 page 64). */
#define P1_LAST_BLOCK 0x80u
/* GPCS v2.4 Table 11-56 (page 201): the LOAD command's INS. */
#define INS_LOAD 0xE8u
/* Table 11-58 (page 202). */
#define TAG_DAP_BLOCK 0xE2u
#define TAG_LOAD_FILE_DATA_BLOCK 0xC4u
#define TAG_ICV 0xD3u
#define TAG_CIPHERED 0xD4u
/* The two members of a DAP Block (Table 11-58): '4F' the Security Domain AID, 'C3' the Load File Data Block Signature. */
#define TAG_SD_AID URDOS_DER_TAG(DER_APPLICATION_PRIMITIVE, 15u)
#define TAG_SIGNATURE URDOS_DER_TAG(URDOS_DER_PRIVATE, 3u)
#define DER_APPLICATION_PRIMITIVE 0x40u
/* B.2.3: the first octet of the padding of a block of AES. */
#define PADDING_FIRST 0x80u
/* Table 11-42 (page 190): AIDs of 5 to 16 octets; a hash of '00' to '7F' octets. */
#define AID_MIN 5u
#define AID_MAX 16u
#define HASH_LEN_MAX 0x7Fu
/* The MNO-SD is the profile's first domain, its Issuer Security Domain. */
#define MNO_SD 0u
/* The rooms a load gives an owner's area it has none of: the image tool's (R's D9, K's D11: 128 and 256 units). */
#define PACKAGE_ROOM URDOS_LOAD_FILE_AREA_ROOM
#define HEAP_ROOM 256u
/* A length of Table 11-42 above one octet: '81 80' to '81 FF', '82 01 00' to '82 FF FF'. */
#define LENGTH_ONE_MAX 0x80u
#define LENGTH_TWO 0x81u
#define LENGTH_THREE 0x82u
/* The length octets of 'C4' still to come before its first one was read. */
#define LENGTH_UNREAD 0xFFu
/* The Memory Management data objects of Table 11-48: "'FFFF' ... shall be ignored" (CIC v2.1 clause 5.8.3.4, page 53). */
#define LIMIT_IGNORED 0xFFFFu

/* Tags of the Load Parameters (Table 11-48, page 195) as urdos/package.h writes them. */
#define DER_APPLICATION 0x40u
#define DER_PRIVATE_CONSTRUCTED 0xE0u
#define TAG_SYSTEM_SPECIFIC URDOS_DER_TAG(DER_PRIVATE_CONSTRUCTED, 15u)  /* 'EF' */
#define TAG_CONTROL_REFERENCE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 22u) /* 'B6' */
#define TAG_CODE_LIMIT URDOS_DER_TAG(URDOS_DER_PRIVATE, 6u)               /* 'C6' */
#define TAG_VOLATILE_LIMIT URDOS_DER_TAG(URDOS_DER_PRIVATE, 7u)           /* 'C7' */
#define TAG_DATA_LIMIT URDOS_DER_TAG(URDOS_DER_PRIVATE, 8u)               /* 'C8' */
#define TAG_FORMAT_ID URDOS_DER_TAG(URDOS_DER_PRIVATE, 13u)               /* 'CD' */
#define TAG_FORMAT_PARAMETERS URDOS_DER_TAG(URDOS_DER_PRIVATE, 29u)       /* 'DD' */
#define TAG_TV_ID_NUMBER URDOS_DER_TAG(DER_APPLICATION, 2u)               /* '42' */
#define TAG_TV_IMAGE_NUMBER URDOS_DER_TAG(DER_APPLICATION, 5u)            /* '45' */
#define TAG_PROVIDER_ID URDOS_DER_TAG(DER_APPLICATION, 32u)               /* '5F20' */
#define TAG_TOKEN_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 19u)                /* '93' */

/* ---- what the load consults ---- */

/* GPCS v2.4 Table 11-2 (page 157): INSTALL, LOAD and DELETE need AUTHENTICATED. */
bool urdos_sd_authenticated(const urdos_sd_call *call)
{
    return (call->level & URDOS_SCP03_AUTHENTICATED) != 0u;
}

static bool authenticated(const urdos_sd_call *call)
{
    return urdos_sd_authenticated(call);
}

/* The owner of the domain's package area: the ISD-A, or the enabled profile; false for a domain that has none. */
bool urdos_sd_load_owner(const urdos_card *card, bool platform, uint16_t *owner)
{
    uint16_t slot = 0u;
    bool enabled = false;

    if (card->platform == NULL) {
        return false;
    }
    if (platform) {
        *owner = URDOS_AREA_ISDA;
        return true;
    }
    if (!urdos_platform_current(card->platform, &slot, &enabled) || !enabled) {
        return false;
    }
    *owner = slot;
    return true;
}

static bool owner_of(const urdos_card *card, bool platform, uint16_t *owner)
{
    return urdos_sd_load_owner(card, platform, owner);
}

/* The card's runtime's area of `kind` for `owner` when it holds it open, else NULL (urdos/applet_rt.h). */
static urdos_area *placed(const urdos_card *card, uint16_t owner, urdos_area_kind kind)
{
    return urdos_applet_rt_area(card, owner, kind);
}

/*
 * The owner's area of `kind`, open in the card's place: made when the owner has none (with `room` units, *made says so)
 * and opened as the card opens its areas (urdos_card_applet_areas). NULL when it cannot be made or the place cannot hold it.
 */
static urdos_area *placed_or_made(urdos_card *card, uint16_t owner, urdos_area_kind kind, uint16_t room, bool *made)
{
    urdos_area *a = placed(card, owner, kind);
    uint16_t has = 0u;
    uint32_t extent = 0u;

    if (a != NULL || card->applet_rt == NULL) {
        return a;
    }
    if (!urdos_platform_area_info(card->platform, owner, kind, &has, &extent)) {
        if (urdos_platform_area_create(card->platform, owner, kind, room) != URDOS_PLATFORM_OK) {
            return NULL;
        }
        *made = true;
    }
    urdos_card_applet_areas(card);
    return placed(card, owner, kind);
}

static urdos_area *heap_for_card(void *ctx)
{
    urdos_card *card = ctx;

    return placed_or_made(card, card->load.owner, URDOS_AREA_HEAP, HEAP_ROOM, &card->load.made_heap);
}

/*
 * The areas a refused load made, taken away again (CIC v2.1 clause 5.9.2: "the content of the card is not altered in any
 * way"): they hold nothing of anyone's, an area a load makes being its owner's first. Inside the transaction.
 */
static void unmade(urdos_card *card)
{
    bool any = false;

    if (card->load.made_heap && urdos_platform_area_delete(card->platform, card->load.owner, URDOS_AREA_HEAP) == URDOS_PLATFORM_OK) {
        any = true;
    }
    if (card->load.made_package && urdos_platform_area_delete(card->platform, card->load.owner, URDOS_AREA_PACKAGE) == URDOS_PLATFORM_OK) {
        any = true;
    }
    if (any) {
        urdos_card_applet_areas(card);
    }
}

void urdos_sd_load_install_apps(urdos_card *card, struct urdos_install *install, uint16_t slot)
{
    memset(&install->apps, 0, sizeof(install->apps));
    if (card->platform == NULL || !urdos_applet_rt_runs(card->applet_rt)) {
        return;
    }
    install->apps.card = card;
    install->apps.platform = card->platform;
    install->apps.slot = slot;
    install->apps.rt = card->applet_rt;
}

/*
 * The domains whose DAP Block a load needs (GPCS v2.4 clause 9.3.5, page 110; CIC v2.1 clause 5.9.2.3, page 65), one bit
 * per index of the owner's file system: the associated domain when it has DAP Verification, and every domain with
 * Mandated DAP Verification that is PERSONALIZED ("only applicable to a Security Domain other than the Issuer Security
 * Domain": the MNO-SD's counts in any state). Each is held for itself at the Load File Data Block (page 111: "Ensure
 * that the above Security Domain has successfully verified a DAP"), so a DAP of another domain stands in for none.
 */
static uint32_t dap_required(const urdos_fs *fs, bool platform, uint8_t associated_index, const urdos_sd *associated)
{
    urdos_sd sd;
    uint32_t need = 0u;
    uint8_t i;

    if (urdos_privilege_held(associated->privileges, (uint32_t)URDOS_PRIV_DAP_VERIFICATION) && associated_index < URDOS_SD_MAX) {
        need |= 1u << associated_index;
    }
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (urdos_sd_read(fs, i, &sd) && urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION) &&
            ((!platform && i == MNO_SD) || sd.life_cycle == URDOS_SD_PERSONALIZED)) {
            need |= 1u << i;
        }
    }
    return need;
}

/* ---- the context ---- */

static urdos_area *kept_area(const urdos_card *card)
{
    return card->load.active ? placed(card, card->load.owner, URDOS_AREA_PACKAGE) : NULL;
}

void urdos_sd_load_clear(urdos_card *card)
{
    urdos_wipe(&card->load, sizeof(card->load));
}

/*
 * The load alone ends. The context also holds a personalization session (urdos/sd_load.h perso), which has its own
 * ends (GPCS v2.4 clause 11.11.1: its last block, a refusal, any INSTALL, its own channel's session): it is kept.
 */
static void load_ends_alone(urdos_card *card)
{
    uint8_t kept[sizeof(card->load.perso)];

    memcpy(kept, &card->load.perso, sizeof(kept));
    urdos_sd_load_clear(card);
    memcpy(&card->load.perso, kept, sizeof(kept));
    urdos_wipe(kept, sizeof(kept));
}

void urdos_sd_load_session_end(urdos_card *card, uint8_t channel)
{
    bool load_ends = card->load.active && card->load.transport == (uint8_t)URDOS_SD_BY_SCP03 && card->load.channel == channel;
    bool perso_ends = card->load.perso.active && card->load.perso.transport == (uint8_t)URDOS_SD_BY_SCP03 && card->load.perso.channel == channel;

    /*
     * The load and the personalization session share the context but not their channel. Each ends with its own
     * channel's session: a personalization session on another channel (another domain's secure channel, or a
     * secured packet's) outlives the load's end, and a load on another channel the personalization session's end.
     */
    if (load_ends && perso_ends) {
        urdos_sd_load_clear(card);
    } else if (load_ends) {
        load_ends_alone(card);
    } else if (perso_ends) {
        urdos_sd_personalization_end(card);
    }
}

/*
 * The load ends: what it kept given back in the transaction of the command that ends it, and the context deleted. A
 * storage that refuses dooms that transaction; the context goes either way.
 */
static void abandon(urdos_card *card)
{
    urdos_area *a = kept_area(card);

    if (a != NULL && a->slice.tx->open && card->load.extent != 0u) {
        (void)urdos_applet_rt_load_file_trim(a);
    }
    if (a != NULL && a->slice.tx->open) {
        unmade(card);
    }
    load_ends_alone(card);
}

/* A refusal of a LOAD: the load is over (CIC v2.1 clause 5.9.2). */
static urdos_sw refused(urdos_card *card, urdos_sw sw)
{
    abandon(card);
    return sw;
}

/* ---- INSTALL [for load] ---- */

/*
 * A length of Table 11-42 that takes one to three octets: '00' to '80' (the length 128 "may also be coded on one byte as
 * '80'"), '81 80' to '81 FF', '82 01 00' to '82 FF FF'. False for anything else or fewer octets than it needs.
 */
bool urdos_sd_long_length(const uint8_t *d, size_t len, size_t *at, uint16_t *value)
{
    uint8_t first;

    if (*at >= len) {
        return false;
    }
    first = d[*at];
    if (first <= LENGTH_ONE_MAX) {
        *value = first;
        *at += 1u;
        return true;
    }
    if (first == LENGTH_TWO && len - *at >= 2u && d[*at + 1u] >= 0x80u) {
        *value = d[*at + 1u];
        *at += 2u;
        return true;
    }
    if (first == LENGTH_THREE && len - *at >= 3u && d[*at + 1u] != 0u) {
        *value = (uint16_t)(((uint16_t)d[*at + 1u] << 8) | d[*at + 2u]);
        *at += 3u;
        return true;
    }
    return false;
}

typedef struct {
    const uint8_t *aid;
    uint8_t aid_len;
    const uint8_t *sd_aid;
    uint8_t sd_aid_len;
    const uint8_t *hash;
    uint8_t hash_len;
    const uint8_t *params;
    uint16_t params_len;
    size_t token_at; /* Where the Load Token's length field begins, what the token is over before it */
    const uint8_t *token;
    uint16_t token_len;
} load_request;

/* Table 11-42 (page 190) whole: its six fields in order, every length in its range, nothing behind the last. */
static bool request_read(const uint8_t *d, size_t len, load_request *r)
{
    size_t at = 0u;
    uint16_t n = 0u;

    memset(r, 0, sizeof(*r));
    if (d == NULL || len < 1u) {
        return false;
    }
    r->aid_len = d[at++];
    if (r->aid_len < AID_MIN || r->aid_len > AID_MAX || len - at < (size_t)r->aid_len + 1u) {
        return false;
    }
    r->aid = &d[at];
    at += r->aid_len;
    r->sd_aid_len = d[at++];
    if ((r->sd_aid_len != 0u && (r->sd_aid_len < AID_MIN || r->sd_aid_len > AID_MAX)) || len - at < (size_t)r->sd_aid_len + 1u) {
        return false;
    }
    r->sd_aid = &d[at];
    at += r->sd_aid_len;
    r->hash_len = d[at++];
    if (r->hash_len > HASH_LEN_MAX || len - at < r->hash_len) {
        return false;
    }
    r->hash = &d[at];
    at += r->hash_len;
    if (!urdos_sd_long_length(d, len, &at, &n) || len - at < n) {
        return false;
    }
    r->params = &d[at];
    r->params_len = n;
    at += n;
    r->token_at = at;
    if (!urdos_sd_long_length(d, len, &at, &n) || len - at < n) {
        return false;
    }
    r->token = &d[at];
    r->token_len = n;
    at += n;
    return at == len;
}

/* A Memory Management data object (Table 11-48 and its text, page 196): two octets up to 32767, four above it. */
bool urdos_sd_memory_value(const urdos_der_item *item, uint32_t *value)
{
    if (item->length == 2u) {
        *value = ((uint32_t)item->value[0] << 8) | item->value[1];
        return true;
    }
    if (item->length == 4u) {
        *value = ((uint32_t)item->value[0] << 24) | ((uint32_t)item->value[1] << 16) | ((uint32_t)item->value[2] << 8) | item->value[3];
        return *value > 0x7FFFu;
    }
    return false;
}

typedef struct {
    bool code_given;
    uint32_t code;
    bool data_given;
    uint32_t data;
} load_parameters;

/*
 * The Load Parameters field (Table 11-48, page 195), BER-TLV (CIC v2.1 clause 5.8.3.4, page 53): 'EF' with 'C6', 'C7',
 * 'C8', 'CD', 'DD', and 'B6' with '42', '45', '5F20', '93'. What this card does with each: 'C6' and 'C8' checked against
 * the room of the owner's package area and heap ('FFFF' ignored); 'C7', the volatile one, which is DEPRECATED, ignored
 * ("If the tag is not supported by the implementation, then it may be ignored"); 'CD' and 'DD' "may be ignored by other
 * implementations" (page 196), and are; 'B6' is Delegated Management's (CIC: supported "if the implementation supports
 * Delegated Management"), read for its form and not kept, its '5F20' with it (D14). A tag beside these: "The support of
 * other tags within Load Parameters remains out of scope" (page 53): read over. False for a field that is not BER-TLV,
 * or a value of the wrong length.
 */
static bool parameters_read(const uint8_t *d, size_t len, load_parameters *p)
{
    size_t at = 0u;
    urdos_der_item item;
    urdos_der_in_status s;

    memset(p, 0, sizeof(*p));
    while ((s = urdos_der_in_next(d, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        size_t in = 0u;
        urdos_der_item member;
        urdos_der_in_status m;

        if (item.tag != TAG_SYSTEM_SPECIFIC && item.tag != TAG_CONTROL_REFERENCE) {
            continue;
        }
        while ((m = urdos_der_in_next(item.value, item.length, &in, &member)) == URDOS_DER_IN_ITEM) {
            uint32_t value = 0u;

            if (item.tag == TAG_SYSTEM_SPECIFIC) {
                if (member.tag == TAG_CODE_LIMIT || member.tag == TAG_VOLATILE_LIMIT || member.tag == TAG_DATA_LIMIT) {
                    if (!urdos_sd_memory_value(&member, &value)) {
                        return false;
                    }
                    if (member.tag == TAG_CODE_LIMIT && value != LIMIT_IGNORED) {
                        p->code_given = true;
                        p->code = value;
                    } else if (member.tag == TAG_DATA_LIMIT && value != LIMIT_IGNORED) {
                        p->data_given = true;
                        p->data = value;
                    }
                } else if ((member.tag == TAG_FORMAT_ID && member.length != 1u) || (member.tag == TAG_FORMAT_PARAMETERS && member.length < 1u)) {
                    return false;
                }
            } else if ((member.tag == TAG_TV_ID_NUMBER || member.tag == TAG_TV_IMAGE_NUMBER || member.tag == TAG_PROVIDER_ID ||
                        member.tag == TAG_TOKEN_ID) &&
                       member.length < 1u) {
                return false;
            }
        }
        if (m == URDOS_DER_IN_BAD) {
            return false;
        }
    }
    return s == URDOS_DER_IN_END;
}

/* The octets an owner's area of `kind` can still take: its room past its extent, or the room a load would make it with. */
uint32_t urdos_sd_load_room_left(const urdos_card *card, uint16_t owner, urdos_area_kind kind, uint16_t default_room)
{
    uint16_t room = 0u;
    uint32_t extent = 0u;
    uint32_t octets;

    if (!urdos_platform_area_info(card->platform, owner, kind, &room, &extent)) {
        room = default_room;
        extent = 0u;
    }
    octets = (uint32_t)room * card->platform->unit;
    return (octets > extent) ? octets - extent : 0u;
}

urdos_sw urdos_sd_install_for_load(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    load_request r;
    load_parameters p;
    urdos_fs *fs = urdos_domain_fs(card, call->platform);
    urdos_sd me;
    urdos_sd associated;
    uint8_t associated_index = call->domain;
    uint16_t owner = 0u;
    bool needs_token;
    const uint8_t *token_id = NULL;
    size_t token_id_len = 0u;
    bool delegated = false;
    bool receipt_any = false;
    uint8_t receipt_generator = 0u;

    if (!authenticated(call)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* CIC v2.1 clause 5.8.2.2 (page 50): the combined process is not supported, so P2 other than '00' is '6A 86'. */
    if (cmd->p2 != P2_NO_INFORMATION) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* CIC v2.1 clause 5.8.2.3 (page 51): "If the data field is not formatted correctly, a response of '6A80'". */
    if (!request_read(cmd->data, cmd->data_len, &r) || !parameters_read(r.params, r.params_len, &p)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * UICC Configuration v2.0 clause 3.1.7 (page 16): SHA-256 at least; SHA-384 and SHA-512 "may be supported",
     * and are, told by the hash's length (GPCS v2.4 section C.2, page 254). GPCS v2.4 section C.2 (page 253):
     * "The OPEN shall verify the integrity of the Load File Data Block prior to creating an Executable Load
     * File", so a hash the card cannot compute is refused, not passed over: SHA-1 is DEPRECATED (Table C-3).
     */
    if (r.hash_len != 0u && !urdos_lfdbh_length(r.hash_len)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (fs == NULL || !urdos_sd_read(fs, call->domain, &me) || !owner_of(card, call->platform, &owner)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * GPCS v2.4 clause 9.3.5 (page 108): the domain's "own security policy; e.g. check that its Life Cycle State is
     * PERSONALIZED (only applicable to a Security Domain other than the Issuer Security Domain)". The MNO-SD is the
     * profile's; the ISD-A is read as a supplementary domain (section 6 there).
     */
    if ((call->platform || call->domain != MNO_SD) && me.life_cycle != URDOS_SD_PERSONALIZED) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Page 109: "Check that the requesting on-card entity is a Security Domain with
     * Delegated Management or Authorized Management privilege" (Delegated Management).
     */
    if (!urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT) &&
        !urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Page 109: with Delegated Management, and with Authorized Management "and the off-card entity at the origin of the
     * load request is not authenticated as its Security Domain Provider ... check that a Load Token is present" (a
     * session on another domain's keys is not this domain's provider). CIC v2.1 clause 5.8.3.5 (page 53): a token at a
     * domain that needs none '6A80'; verified "by the closest Security Domain having the Token Verification privilege up
     * in the hierarchy", '6982' when it fails; section C.2: the hash "is required ... if Delegated Management loading is
     * occurring" (a needed token that is not there is a token that does not verify, '6982').
     */
    needs_token = urdos_token_needed(&me, call->key_domain == call->domain);
    if (!needs_token && r.token_len != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (needs_token) {
        urdos_sw tsw;

        /* No token where one is needed (the same for a session on another domain's keys). */
        if (r.token_len == 0u) {
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        if (r.hash_len == 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        (void)urdos_token_id_of(r.params, r.params_len, &token_id, &token_id_len);
        tsw = urdos_token_verify(fs, call->domain, cmd->p1, cmd->p2, cmd->data, r.token_at, r.token, r.token_len, token_id, token_id_len,
                                 r.hash_len);
        if (tsw != URDOS_SW_OK) {
            return tsw;
        }
    }
    /* Section C.1.1.2: a receipt that cannot be made fails the operation, so it is looked at before anything changes. */
    if (urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        urdos_sw rsw = urdos_receipt_ready(fs, call->domain, &receipt_any, &receipt_generator);

        if (rsw != URDOS_SW_OK) {
            return rsw;
        }
        delegated = true;
    }
    /*
     * The load links and runs on the applet runtime: a card that has none takes no load file. A
     * build without an applet runtime (meson option applet_runtime false) gives no place, so it
     * answers here too: '6985' "Conditions of use not satisfied", GPCS v2.4 Table 11-10 (page 161).
     */
    if (!urdos_applet_rt_runs(card->applet_rt)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Page 109: "Check that the AID of the Load File is not already present in the GlobalPlatform Registry as an
     * Executable Load File or Application"; CIC v2.1 clause 5.8.3.1 (page 52): '6985'.
     */
    if (urdos_sd_aid_taken(card, owner, call->platform, r.aid, r.aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Amd H v1.1 page 20, "INSTALL [for load] ... an ELF with the same AID as one of the Application instances expected to be created". */
    if (urdos_elf_expected_instance(card, owner, r.aid, r.aid_len)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * The associated domain (CIC v2.1 clause 5.8.3.2, page 52): none named, the one performing the load. Named: '6A88'
     * when no domain of this owner has the AID (a domain of another owner is none here: SGP.27 v1.0 rule 3); '6985'
     * for the ISD named by a supplementary domain, for one not PERSONALIZED, and for any other than the one performing
     * the load, by its acceptance policy: tag '82' of its install parameters (CIC v2.1 clause 3.3.1.3, Table 3-5,
     * pages 29 and 30; D8). CIC-02: the policy kept at its INSTALL (urdos_sd_install_params_read: absent, the default
     * '00', "SD does not accept the operation ... except if the SD is the one triggering the operation"), its
     * Executable Load File octet, by the rows of Table 3-5 (urdos_sd_accepts); the ISD's is '00' whatever it keeps.
     */
    associated = me;
    if (r.sd_aid_len != 0u) {
        if (!urdos_sd_by_aid(fs, r.sd_aid, r.sd_aid_len, &associated_index) || !urdos_sd_read(fs, associated_index, &associated) ||
            associated.aid_len != r.sd_aid_len) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (associated_index != call->domain) {
            urdos_sd_install_params tp;
            bool isd = !call->platform && associated_index == MNO_SD;

            if (isd || associated.life_cycle != URDOS_SD_PERSONALIZED ||
                !urdos_sd_install_params_read(fs, associated_index, isd, &tp) ||
                !urdos_sd_accepts(fs, call->platform, associated_index, call->domain, tp.accept_extradition[1])) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
        }
    }
    /*
     * CIC v2.1 clause 5.8.3.3 (page 52): the hash is required when the associated domain has DAP Verification or
     * Ciphered LFDB, or a domain with Mandated DAP is there. The LOAD that follows is then refused for its DAP Block or
     * its ciphering (B5, B6), but the request is checked as the configuration has it.
     */
    if (r.hash_len == 0u &&
        (dap_required(fs, call->platform, associated_index, &associated) != 0u ||
         urdos_privilege_held(associated.privileges, (uint32_t)URDOS_PRIV_CIPHERED_LOAD_FILE_DATA_BLOCK))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* CIC v2.1 clause 5.8.3.4 (page 53): 'C6' and 'C8' "currently available", else '6A84'; this card tells code from data. */
    if ((p.code_given && p.code > urdos_sd_load_room_left(card, owner, URDOS_AREA_PACKAGE, PACKAGE_ROOM)) ||
        (p.data_given && p.data > urdos_sd_load_room_left(card, owner, URDOS_AREA_HEAP, HEAP_ROOM))) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /* GPCS v2.4 clause 11.5.3.1 (page 200): "a single byte of '00' shall be returned". */
    if (call->response_room < 1u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* One load at a time (CIC v2.1 clause 5.8.3, page 52): a new request ends the one before and gives back what it kept. */
    abandon(card);
    card->load.active = true;
    card->load.transport = (uint8_t)call->transport;
    card->load.channel = card->channel;
    card->load.domain = call->domain;
    card->load.platform = call->platform;
    card->load.owner = owner;
    card->load.aid_len = r.aid_len;
    memcpy(card->load.aid, r.aid, r.aid_len);
    card->load.sd_aid_len = associated.aid_len;
    memcpy(card->load.sd_aid, associated.aid, associated.aid_len);
    card->load.sd_index = associated_index;
    card->load.hash_given = r.hash_len != 0u;
    card->load.hash_len = r.hash_len;
    if (card->load.hash_given) {
        memcpy(card->load.hash, r.hash, r.hash_len);
    }
    card->load.part = (uint8_t)URDOS_LOAD_AT_TAG;
    card->load.delegated = delegated;
    card->load.receipt_any = receipt_any;
    card->load.receipt_generator = receipt_generator;
    card->load.token_id_len = (uint8_t)token_id_len;
    if (token_id_len != 0u) {
        memcpy(card->load.token_id, token_id, token_id_len);
    }
    resp->buf[0] = 0x00u;
    resp->len = 1u;
    return URDOS_SW_OK;
}

/* ---- LOAD ---- */

/* Whether the context is one this LOAD goes on with: begun by this domain on this transport (and channel), and its area as it left it. */
static bool context_holds(const urdos_card *card, const urdos_sd_call *call)
{
    const urdos_sd_load_context *l = &card->load;
    uint16_t owner = 0u;
    urdos_area *a;

    if (!l->active || l->transport != (uint8_t)call->transport || l->domain != call->domain || l->platform != call->platform ||
        (call->transport == URDOS_SD_BY_SCP03 && l->channel != card->channel) || !owner_of(card, call->platform, &owner) ||
        owner != l->owner) {
        return false;
    }
    if (l->extent == 0u) {
        return true;
    }
    a = placed(card, l->owner, URDOS_AREA_PACKAGE);
    return a != NULL && a->extent == l->extent;
}

/*
 * The Ciphered Load File Data Block key of the associated domain, '75' '01' (CIC v2.1 Table 4-2, page 38):
 * an AES key ("The cryptographic AES scheme shall be supported", UICC Configuration v2.0 clause 3.1.6; DES
 * is DEPRECATED and SM4 regional, X5). False when the domain has none (GPCS v2.4 C.1.3: "Decryption of
 * Load File Data Blocks shall fail if the Ciphered Load File Data Block key is not present").
 */
static bool lfdb_key(const urdos_fs *fs, uint8_t domain, urdos_sd_record *key)
{
    if (!urdos_sd_record_for_holder(fs, domain, URDOS_KVN_LFDB, URDOS_KID_MECHANISM, key)) {
        return false;
    }
    return key->count == 1u && key->c[0].type == URDOS_SD_AES_TYPE && (key->c[0].len == 16u || key->c[0].len == 24u || key->c[0].len == 32u) &&
           key->c[0].at <= key->values_len && key->c[0].len <= key->values_len - key->c[0].at;
}

/* The Load File Data Block's tag and length are read: what the load needs before it is checked, and where its octets will be kept. */
static urdos_sw data_block_begins(urdos_card *card)
{
    urdos_sd_load_context *l = &card->load;
    urdos_fs *fs = urdos_domain_fs(card, l->platform);
    urdos_sd associated;
    urdos_area *a;
    urdos_load_file_status kept;
    bool ciphered_privilege;

    if (fs == NULL || !urdos_sd_read(fs, l->sd_index, &associated)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * GPCS v2.4 clause 9.3.5 (page 110) and CIC v2.1 clause 5.9.2.3 (page 65): a DAP Block
     * identifying the domain "shall precede the Load File Data Block. If no such DAP Block
     * is present, a response of '6985'". Each domain that needs one has verified its own.
     */
    if ((dap_required(fs, l->platform, l->sd_index, &associated) & ~l->dap_verified) != 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * CIC v2.1 page 65: "If the Security Domain that is to be associated with the Executable Load File has the Ciphered
     * Load File Data Block privilege, then tag 'D4' shall be present (instead of tag 'C4')"; GPCS v2.4 page 202:
     * "Otherwise the Load File Data Block shall be sent unencrypted using tag 'C4'"; 'D3' is the ICV of 'D4' (C.6).
     */
    ciphered_privilege = urdos_privilege_held(associated.privileges, (uint32_t)URDOS_PRIV_CIPHERED_LOAD_FILE_DATA_BLOCK);
    if (ciphered_privilege && !l->ciphered) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if ((!ciphered_privilege && l->ciphered) || (l->icv_given && !l->ciphered)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (l->ciphered) {
        urdos_sd_record key;
        bool usable = lfdb_key(fs, l->sd_index, &key);
        bool strong = usable && urdos_gp_hash_meets(&key, l->hash_len);

        urdos_wipe(&key, sizeof(key));
        /*
         * GPCS v2.4 C.6 (page 271): "If tag 'D3' is missing, a zero ICV shall be used";
         * TS 102 226 v19 clause 10.1 (page 40) says "The ICV ... is mandatory for AES". CBC over
         * blocks padded by B.2.3, so whole blocks.
         */
        if (l->size % URDOS_AES_BLOCK != 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (!l->icv_given) {
            memset(l->icv, 0, sizeof(l->icv));
        }
        /* C.1.3, and Table C-3: the hash has to be as strong as the cipher's key ("the OPEN shall check that this algorithm does fulfill the requirements from all the mechanisms"). */
        if (!usable || !strong) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        memcpy(l->chain, l->icv, sizeof(l->chain));
        l->gathered = 0u;
        l->held_full = false;
        l->clear = 0u;
    }
    a = placed_or_made(card, l->owner, URDOS_AREA_PACKAGE, PACKAGE_ROOM, &l->made_package);
    if (a == NULL) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /* For 'D4' the room of the cipher text, which is longer than the clear text by its padding: what is not used is given back at the end. */
    kept = urdos_applet_rt_load_file_keep(a, l->size, &l->at);
    if (kept == URDOS_LOAD_FILE_ERR_STORAGE) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (kept != URDOS_LOAD_FILE_OK) {
        /* GPCS v2.4 Table 11-60 (page 203): '6A84' "Not enough memory space"; a registry that does not read '6581'. */
        return (kept == URDOS_LOAD_FILE_ERR_FULL || kept == URDOS_LOAD_FILE_ERR_PARAMETER) ? URDOS_SW_NOT_ENOUGH_MEMORY
                                                                                              : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    l->extent = a->extent;
    return URDOS_SW_OK;
}

/*
 * One DAP Block whole (Table 11-58: '4F' the Security Domain AID, 5 to 16 octets, then 'C3' the Load File Data Block Signature,
 * both mandatory), verified at once against the hash of INSTALL [for load] (GPCS v2.4 page 110: "Verify that the DAP matches
 * the Load File Data Block Hash received in the load request"), before any octet of the Load File Data Block is kept. CIC v2.1
 * clause 5.9.2.3 (page 65): "If that Security Domain is not in the Life Cycle State PERSONALIZED or if the Security Domain
 * fails verifying the signature, a response of '6982'"; "If the Load File Data Block Hash was not present in the INSTALL [for
 * load] command, a response of '6982'". A domain the owner does not have, or one without DAP or Mandated DAP Verification (page
 * 110: "Check that each DAP verification request ... relates to a Security Domain present in the GlobalPlatform Registry with
 * DAP or Mandated DAP Verification privilege"), cannot verify: '6982' too. The MNO-SD is the profile's Issuer Security Domain,
 * which page 110 leaves out of the state check.
 */
static urdos_sw dap_block(urdos_card *card)
{
    urdos_sd_load_context *l = &card->load;
    const urdos_fs *fs = urdos_domain_fs(card, l->platform);
    urdos_der_item aid;
    urdos_der_item signature;
    size_t at = 0u;
    uint8_t index = 0u;
    urdos_sd sd;
    urdos_gp_sig v;

    if (urdos_der_in_next(l->small, l->small_size, &at, &aid) != URDOS_DER_IN_ITEM || aid.tag != TAG_SD_AID || aid.length < AID_MIN ||
        aid.length > AID_MAX || urdos_der_in_next(l->small, l->small_size, &at, &signature) != URDOS_DER_IN_ITEM ||
        signature.tag != TAG_SIGNATURE || signature.length == 0u || at != l->small_size) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!l->hash_given || fs == NULL || !urdos_sd_by_aid(fs, aid.value, (uint8_t)aid.length, &index) || index >= URDOS_SD_MAX ||
        !urdos_sd_read(fs, index, &sd) || sd.aid_len != aid.length) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (!urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_DAP_VERIFICATION) &&
        !urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if ((l->platform || index != MNO_SD) && sd.life_cycle != URDOS_SD_PERSONALIZED) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    v = urdos_dap_verify(fs, index, l->hash, l->hash_len, signature.value, signature.length);
    if (v == URDOS_GP_SIG_NOT_CHECKED) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (v != URDOS_GP_SIG_OK) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    l->dap_verified |= 1u << index;
    return URDOS_SW_OK;
}

/* The small object read whole: a DAP Block, or the ICV (C.6: "The length of the ICV shall be the block size": AES's 16; 8 is DES's, DEPRECATED). */
static urdos_sw small_done(urdos_card *card)
{
    urdos_sd_load_context *l = &card->load;

    if (l->small_tag == TAG_DAP_BLOCK) {
        return dap_block(card);
    }
    if (l->small_size != sizeof(l->icv)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(l->icv, l->small, sizeof(l->icv));
    l->icv_given = true;
    return URDOS_SW_OK;
}

/*
 * Octets of a Ciphered Load File Data Block deciphered as they come (CIC v2.1 page 65: "requested to decipher
 * subparts of the Ciphered Load File Data Block as they are received in LOAD commands"): AES in CBC (B.2.1)
 * from the ICV, each clear block written to the area once the next shows it is not the last; the last one keeps
 * its padding of B.2.3 ('80' then zeroes) until the end. The key is read for the command and wiped after it.
 */
static urdos_sw deciphered(urdos_card *card, urdos_area *a, const uint8_t *d, size_t n)
{
    urdos_sd_load_context *l = &card->load;
    const urdos_fs *fs = urdos_domain_fs(card, l->platform);
    urdos_sd_record key;
    urdos_aes aes;
    uint8_t clear[URDOS_AES_BLOCK];
    size_t i = 0u;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t k;
    /*
     * A424: the domain's key is long-term; under the command's masks (urdos/mask.h) its inverse cipher is masked,
     * each clear block coming out under one mask of this command and unmasked after the chaining value goes in.
     */
    urdos_aes_masked masked;
    uint8_t mask[URDOS_AES_BLOCK];
    uint8_t zero[URDOS_AES_BLOCK];
    bool armed = urdos_mask_armed();

    if (fs == NULL || !lfdb_key(fs, l->sd_index, &key)) {
        urdos_wipe(&key, sizeof(key));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(zero, 0, sizeof(zero));
    memset(&masked, 0, sizeof(masked));
    memset(&aes, 0, sizeof(aes));
    if (armed ? (!urdos_aes_masked_set_key_decrypt(&masked, &key.values[key.c[0].at], key.c[0].len) || !urdos_mask_draw(mask, sizeof(mask)))
              : (urdos_mask_aes_plain_noted(), !urdos_aes_set_key(&aes, &key.values[key.c[0].at], key.c[0].len, true))) {
        urdos_wipe(&key, sizeof(key));
        urdos_aes_masked_clear(&masked);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_wipe(&key, sizeof(key));
    while (i < n && sw == URDOS_SW_OK) {
        size_t take = URDOS_AES_BLOCK - l->gathered;

        if (take > n - i) {
            take = n - i;
        }
        memcpy(&l->gather[l->gathered], &d[i], take);
        l->gathered = (uint8_t)(l->gathered + take);
        i += take;
        if (l->gathered < URDOS_AES_BLOCK) {
            break;
        }
        l->gathered = 0u;
        if (armed ? !urdos_aes_masked_decrypt(&masked, l->gather, zero, clear, mask) : !urdos_aes_block(&aes, l->gather, clear)) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
            break;
        }
        for (k = 0u; k < URDOS_AES_BLOCK; k++) {
            clear[k] ^= l->chain[k];
            if (armed) {
                clear[k] ^= mask[k];
            }
        }
        memcpy(l->chain, l->gather, sizeof(l->chain));
        if (l->held_full) {
            if (a == NULL || urdos_area_write(a, l->at + l->clear, l->held, sizeof(l->held)) != URDOS_PLATFORM_OK) {
                sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
                break;
            }
            l->clear += (uint32_t)sizeof(l->held);
        }
        memcpy(l->held, clear, sizeof(l->held));
        l->held_full = true;
    }
    urdos_aes_clear(&aes);
    urdos_aes_masked_clear(&masked);
    urdos_wipe(mask, sizeof(mask));
    urdos_wipe(clear, sizeof(clear));
    return sw;
}

/*
 * The last clear block's padding taken off (B.2.3: "Append an '80' ... Append binary zeroes"), what is left of it written,
 * and the Load File Data Block's length become the clear text's: what the hash and the link are over (CIC v2.1 page 65:
 * "the Load File Data Block Hash and DAP signatures shall be computed, as usual, over the clear text"). '6A80' for a
 * block whose padding is not there.
 */
static urdos_sw deciphered_end(urdos_card *card, urdos_area *a)
{
    urdos_sd_load_context *l = &card->load;
    uint8_t left = URDOS_AES_BLOCK;

    while (left > 0u && l->held[left - 1u] == 0x00u) {
        left--;
    }
    if (!l->held_full || left == 0u || l->held[left - 1u] != PADDING_FIRST) {
        return URDOS_SW_INCORRECT_DATA;
    }
    left--;
    if (left != 0u && (a == NULL || urdos_area_write(a, l->at + l->clear, l->held, left) != URDOS_PLATFORM_OK)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    l->clear += left;
    urdos_wipe(l->held, sizeof(l->held));
    l->held_full = false;
    /* A Load File Data Block of no octet is no load file (CIC v2.1 clause 5.9.2.3: '6A80'). */
    if (l->clear == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    l->size = l->clear;
    return URDOS_SW_OK;
}

/*
 * A BER length of one to three octets read one octet at a time ('00' to '7F', '81 80' to '81 FF', '82 01 00' to '82 FF
 * FF': "the length fields (e.g. one byte for length values up to 127)", Table 11-58), for the objects kept whole in RAM.
 * True when the length is whole (in *size), false while more octets are to come; *bad for a form that is not one.
 */
static bool small_length(urdos_sd_load_context *l, uint8_t b, bool *bad)
{
    *bad = false;
    if (l->length_octets == LENGTH_UNREAD) {
        if (b < 0x80u) {
            l->small_size = b;
            return true;
        }
        if (b != LENGTH_TWO && b != LENGTH_THREE) {
            *bad = true;
            return false;
        }
        l->length_octets = (uint8_t)(b & 0x7Fu);
        l->small_size = 0u;
        return false;
    }
    if (l->small_size == 0u && b == 0u) {
        *bad = true;
        return false;
    }
    l->small_size = (uint16_t)((l->small_size << 8) | b);
    l->length_octets--;
    if (l->length_octets != 0u) {
        return false;
    }
    if (l->small_size < 0x80u) {
        *bad = true;
        return false;
    }
    return true;
}

/*
 * The octets of one LOAD as Table 11-58 (page 202) has them, read on from where the last LOAD stopped: DAP Blocks
 * ('E2'), each kept whole in RAM and verified when it is whole; then the Load File Data Block, 'C4' in clear or,
 * 'D4' ciphered after its ICV 'D3'; its length in BER (the shortest form: "one byte for length values up to
 * 127"); its octets, which go into the area as they come (deciphered first); and nothing after it. Any other tag,
 * or one out of that order, '6A80' (CIC v2.1 clause 5.9.2.3: "a portion of a correctly formatted Load File").
 */
static urdos_sw read_blocks(urdos_card *card, const uint8_t *d, size_t len)
{
    urdos_sd_load_context *l = &card->load;
    size_t i = 0u;
    urdos_sw sw;

    while (i < len) {
        if (l->part == (uint8_t)URDOS_LOAD_AT_TAG) {
            uint8_t tag = d[i++];

            /* "each DAP Block being introduced by tag 'E2' and preceding the Load File Data Block"; 'D3' once, before 'D4'. */
            if ((tag == TAG_DAP_BLOCK || tag == TAG_ICV) && !l->icv_given) {
                l->small_tag = tag;
                l->length_octets = LENGTH_UNREAD;
                l->small_size = 0u;
                l->small_have = 0u;
                l->part = (uint8_t)URDOS_LOAD_AT_SMALL_LENGTH;
                continue;
            }
            if (tag != TAG_LOAD_FILE_DATA_BLOCK && tag != TAG_CIPHERED) {
                return URDOS_SW_INCORRECT_DATA;
            }
            l->ciphered = tag == TAG_CIPHERED;
            l->part = (uint8_t)URDOS_LOAD_AT_LENGTH;
            l->length_octets = LENGTH_UNREAD;
            l->size = 0u;
        } else if (l->part == (uint8_t)URDOS_LOAD_AT_SMALL_LENGTH) {
            bool bad = false;

            if (!small_length(l, d[i++], &bad)) {
                if (bad) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                continue;
            }
            if (l->small_size == 0u || l->small_size > sizeof(l->small)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            l->part = (uint8_t)URDOS_LOAD_AT_SMALL_VALUE;
        } else if (l->part == (uint8_t)URDOS_LOAD_AT_SMALL_VALUE) {
            size_t n = len - i;

            if (n > (size_t)(l->small_size - l->small_have)) {
                n = (size_t)(l->small_size - l->small_have);
            }
            memcpy(&l->small[l->small_have], &d[i], n);
            l->small_have = (uint16_t)(l->small_have + n);
            i += n;
            if (l->small_have == l->small_size) {
                sw = small_done(card);
                urdos_wipe(l->small, sizeof(l->small));
                if (sw != URDOS_SW_OK) {
                    return sw;
                }
                l->part = (uint8_t)URDOS_LOAD_AT_TAG;
            }
        } else if (l->part == (uint8_t)URDOS_LOAD_AT_LENGTH) {
            uint8_t b = d[i++];

            if (l->length_octets == LENGTH_UNREAD) {
                /* '80' is the indefinite form, which DER does not have; past '84' more than 32 bits. */
                if (b == 0x80u || b > 0x84u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                l->length_octets = (b < 0x80u) ? 0u : (uint8_t)(b & 0x7Fu);
                l->size = (b < 0x80u) ? b : 0u;
                if (l->length_octets != 0u) {
                    continue;
                }
            } else {
                /* The first octet of a longer form is never '00' (the shortest form). */
                if (l->size == 0u && b == 0u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                l->size = (l->size << 8) | b;
                l->length_octets--;
                if (l->length_octets != 0u) {
                    continue;
                }
                if (l->size < 0x80u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
            }
            if (l->size == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            sw = data_block_begins(card);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            l->part = (uint8_t)URDOS_LOAD_AT_VALUE;
        } else if (l->part == (uint8_t)URDOS_LOAD_AT_VALUE) {
            urdos_area *a = placed(card, l->owner, URDOS_AREA_PACKAGE);
            size_t n = len - i;
            urdos_platform_error error;

            if (n > l->size - l->staged) {
                n = l->size - l->staged;
            }
            if (l->ciphered) {
                sw = deciphered(card, a, &d[i], n);
                if (sw != URDOS_SW_OK) {
                    return sw;
                }
            } else {
                error = (a == NULL) ? URDOS_PLATFORM_ERR_STATE : urdos_area_write(a, l->at + l->staged, &d[i], n);
                if (error != URDOS_PLATFORM_OK) {
                    return URDOS_SW_EXEC_MEMORY_PROBLEM;
                }
            }
            l->staged += (uint32_t)n;
            i += n;
            if (l->staged == l->size) {
                if (l->ciphered) {
                    sw = deciphered_end(card, a);
                    if (sw != URDOS_SW_OK) {
                        return sw;
                    }
                }
                l->part = (uint8_t)URDOS_LOAD_AT_END;
            }
        } else {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return URDOS_SW_OK;
}

/* What a refused link answers (GPCS v2.4 Tables 11-10 and 11-60, CIC v2.1 clause 5.9.2.3): D5 for an unsatisfied load. */
static urdos_sw link_answer(urdos_loaded loaded, const urdos_load_link_error *e)
{
    switch (loaded) {
    case URDOS_LOADED:
        return URDOS_SW_OK;
    case URDOS_LOADED_HASH:
        /* CIC v2.1 page 65: the hash "does not match the one received in the INSTALL [for load] command ... '6982'". */
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    case URDOS_LOADED_AID:
    case URDOS_LOADED_FORMAT:
        /* "If the data field does not contain a portion of a correctly formatted Load File, a response of '6A80'". */
        return URDOS_SW_INCORRECT_DATA;
    case URDOS_LOADED_FULL:
    case URDOS_LOADED_LIMIT:
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    case URDOS_LOADED_LINK:
        switch (e->reason) {
        case URDOS_LINK_IMPORT_UNKNOWN:
        case URDOS_LINK_IMPORT_VERSION:
        case URDOS_LINK_NOT_BUILT:
        case URDOS_LINK_DUPLICATE:
            /* What the load file needs is not on the card, or it is already there (CIC v2.1 page 52): '6985' (D5). */
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        case URDOS_LINK_STORE:
        case URDOS_LINK_LIMIT:
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        default:
            return URDOS_SW_INCORRECT_DATA;
        }
    default:
        /* The registry or the storage: "Memory failure" (Table 11-60). */
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
}

/*
 * The Load Confirmation of a load by a domain with Delegated Management (GPCS v2.4 clause 11.6.3.1, CIC v2.1 clause
 * 5.9.2.4): the Load Receipt of Table C-11 over the Confirmation Data, the Executable Load File AID and the
 * associated domain's AID, each with its length; the single '00' when no domain up the hierarchy generates receipts.
 */
static urdos_sw load_confirmation(urdos_card *card, urdos_response *resp, uint16_t room)
{
    urdos_sd_load_context *l = &card->load;
    uint8_t data[2u + 2u * URDOS_APPLET_AID_MAX];
    size_t n = 0u;
    size_t out_len = 0u;
    urdos_sw sw;

    data[n++] = l->aid_len;
    memcpy(&data[n], l->aid, l->aid_len);
    n += l->aid_len;
    data[n++] = l->sd_aid_len;
    memcpy(&data[n], l->sd_aid, l->sd_aid_len);
    n += l->sd_aid_len;
    sw = urdos_receipt_confirm(urdos_domain_fs(card, l->platform), l->receipt_any, l->receipt_generator, data, n,
                               (l->token_id_len != 0u) ? l->token_id : NULL, l->token_id_len, resp->buf, room, &out_len);
    resp->len = (uint16_t)out_len;
    return sw;
}

/*
 * Register UD-17: an AID on the card for the load's owner: what urdos_sd_aid_taken finds
 * (the eUICC's own, the ISD-A, the owner's domains, load files and applet instances) and the
 * Executable Modules of every load file of the owner's registry, and of the ISD-A's when the
 * owner is a profile. Other profiles' registries are not looked into (SGP.27 v1.0 rule 3).
 */
static bool module_in(const urdos_area *a, const uint8_t *aid, uint8_t aid_len)
{
    urdos_load_file_record e;
    uint8_t place;

    for (place = 0u; a != NULL && place < URDOS_LOAD_FILES_MAX; place++) {
        uint8_t m;

        if (!urdos_applet_rt_load_file_at(a, place, &e)) {
            continue;
        }
        for (m = 0u; m < e.modules; m++) {
            uint8_t module[URDOS_APPLET_AID_MAX];
            uint8_t n = 0u;

            if (urdos_applet_rt_load_file_module(a, &e, m, module, &n) && n == aid_len && memcmp(module, aid, n) == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool applet_taken(void *ctx, const uint8_t *aid, uint8_t aid_len)
{
    urdos_card *card = ctx;
    const urdos_sd_load_context *l = &card->load;

#if URDOS_HAS_ELF_UPGRADE
    /*
     * GP Amendment H v1.1 clause 3.2.4.1 NOTE (page 18), GPCS 6.5.1.1's uniqueness "partly
     * superseded ... as the same Executable Module AIDs shall be defined in the old and new ELF
     * versions": a module of another load file of the owner and the same domain, and its
     * instances, do not take the AID (Annex B.5, register UD-17). The rest of the card still
     * does: a domain, a load file (asked by the predicate), the ISD-A and its modules, a reserved
     * AID and an ARA of either file system (an ARA-C or a reserved AID is never given to the new
     * version's module, though the old one's passed urdos_sd_aid_taken at its own load).
     */
    if (urdos_elf_module_expected(card, l->owner, aid, aid_len, l->aid, l->aid_len, l->sd_aid, l->sd_aid_len)) {
        const urdos_fs *fs = urdos_domain_fs(card, l->platform);
        urdos_ara_env env = urdos_ara_card_env(card);
        urdos_sd sd;
        uint8_t index;

        if (urdos_domain_aid_reserved(aid, aid_len) || urdos_ara_aid_taken(&env, aid, aid_len)) {
            return true;
        }
        if ((fs != NULL && urdos_sd_by_aid(fs, aid, aid_len, &index)) ||
            (card->platform != NULL && urdos_sd_read(&card->platform->fs, URDOS_ISD_A_INDEX, &sd) && sd.aid_len == aid_len &&
             memcmp(sd.aid, aid, aid_len) == 0)) {
            return true;
        }
        return !l->platform && module_in(placed(card, URDOS_AREA_ISDA, URDOS_AREA_PACKAGE), aid, aid_len);
    }
#endif
    if (urdos_sd_aid_taken(card, l->owner, l->platform, aid, aid_len)) {
        return true;
    }
    if (module_in(placed(card, l->owner, URDOS_AREA_PACKAGE), aid, aid_len)) {
        return true;
    }
    return !l->platform && module_in(placed(card, URDOS_AREA_ISDA, URDOS_AREA_PACKAGE), aid, aid_len);
}

static urdos_sw last_block(urdos_card *card, urdos_response *resp, uint16_t room)
{
    urdos_sd_load_context *l = &card->load;
    urdos_load_target t;
    urdos_load_file_record entry;
    urdos_load_link_error e;
    urdos_loaded loaded;
    urdos_sw sw;

    memset(&t, 0, sizeof(t));
    t.package = placed(card, l->owner, URDOS_AREA_PACKAGE);
    t.heap = heap_for_card;
    t.heap_ctx = card;
    t.rt = card->applet_rt;
    t.hash_len = l->hash_len;
    t.applet_taken = applet_taken;
    t.applet_taken_ctx = card;
    if (t.package == NULL) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* GPCS v2.4 clause 9.3.5 (page 111): verify the hash, "Create an Executable Load File", its registry entries. */
    loaded = urdos_load_link(&t, l->at, l->size, l->aid, l->aid_len, l->sd_aid, l->sd_aid_len, l->hash_given ? l->hash : NULL, l->digest,
                             &entry, &e);
    sw = link_answer(loaded, &e);
    /*
     * GAP5 (U-S17): static data that found no room in the owner's heap is "Not enough memory space" (GPCS v2.4 Table
     * 11-60, '6A84'). The runtime has doomed the transaction (urdos/applet_rt.h, URDOS_LOADED_STATICS), so nothing of
     * the load is kept (CIC v2.1 clause 5.9.2: "the content of the card is not altered in any way"), and the card gives
     * this answer for the LOAD once the writes are undone (core/src/card.c).
     */
    if (loaded == URDOS_LOADED_STATICS) {
        sw = URDOS_SW_NOT_ENOUGH_MEMORY;
        card->undone_sw = sw;
        card->undone_ins = INS_LOAD;
    }
    /*
     * Amd H v1.1 page 20, "Attempt to reload (any of) the old ELF version(s), unless ... WAITING_RESTORE_FAILED
     * ... distinguished based on their version numbers (transmitted during the loading operation)": the version is the
     * Header component's, known once linked; the refused load goes with the command's transaction.
     */
    if (sw == URDOS_SW_OK && !urdos_elf_load_allowed(card, l->owner, entry.aid, entry.aid_len, entry.major, entry.minor)) {
        urdos_tx_doom(urdos_card_tx(card));
        sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * The load is over either way: done, refused with its room given back, or with a doomed transaction (static fields,
     * the storage) whose writes go with the command. The digest was the context's for this command, where B5's DAP
     * Blocks are verified against it (GPCS v2.4 clause 9.3.5, page 110).
     */
    l->computed = true;
    /* After a fault the command's transaction is gone (the guard's response aborted it): the areas stay, empty, for the next load. */
    if (loaded != URDOS_LOADED && loaded != URDOS_LOADED_STATICS && loaded != URDOS_LOADED_STORAGE && loaded != URDOS_LOADED_FAULT) {
        unmade(card);
    }
    if (sw == URDOS_SW_OK && l->delegated) {
        sw = load_confirmation(card, resp, room);
        /* The receipt could not be made after the load file was linked: the command's writes go with its transaction. */
        if (sw != URDOS_SW_OK) {
            urdos_tx_doom(urdos_card_tx(card));
            resp->len = 0u;
        }
    }
    load_ends_alone(card);
    return sw;
}

urdos_sw urdos_sd_load(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sw sw;

    resp->len = 0u;
    /* CIC v2.1 clause 5.9.2 (page 64): "If a LOAD command is not preceded by a successful INSTALL [for load] command, '6985'". */
    if (!context_holds(card, call)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!authenticated(call)) {
        return refused(card, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    /* CIC v2.1 clause 5.9.2.2 (page 64): from '00', after 'FF' '00' again; "out of sequence, a response of '6A86'". */
    if (cmd->p2 != card->load.next_block) {
        return refused(card, URDOS_SW_INCORRECT_P1P2);
    }
    if (call->response_room < 1u) {
        return refused(card, URDOS_SW_TECHNICAL_PROBLEM);
    }
    sw = read_blocks(card, cmd->data, cmd->data_len);
    if (sw != URDOS_SW_OK) {
        return refused(card, sw);
    }
    card->load.next_block = (uint8_t)(card->load.next_block + 1u);
    if ((cmd->p1 & P1_LAST_BLOCK) != 0u) {
        /* The last block with the Load File Data Block not whole is not a Load File (CIC v2.1 clause 5.9.2.3: '6A80'). */
        if (card->load.part != (uint8_t)URDOS_LOAD_AT_END) {
            return refused(card, URDOS_SW_INCORRECT_DATA);
        }
        uint16_t owner = card->load.owner;
        unsigned elf_sw = URDOS_SW_OK;

        sw = last_block(card, resp, call->response_room);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        /*
         * Amd H v1.1 clause 3.2.3 (page 15), an expected ELF found; with option b3 the Restore Phase before the
         * response, "In case of failure, the LOAD command shall return one of the status words described in Table 4-10".
         */
        if (urdos_elf_after_load(card, owner, &elf_sw) && elf_sw != URDOS_SW_OK) {
            resp->len = 0u;
            return (urdos_sw)elf_sw;
        }
        if (resp->len != 0u) {
            return URDOS_SW_OK;
        }
    }
    /* GPCS v2.4 clause 11.6.3.1 (page 203): a single '00', for a block that is not the last and for the last alike. */
    resp->buf[0] = 0x00u;
    resp->len = 1u;
    return URDOS_SW_OK;
}

/* ---- the step every load ends in ---- */

/*
 * The kept load file is read for its hash as a span of the package area (urdos/area.h
 * urdos_area_span_read), the reader UrdOS's hashes of a kept load file share (core/src/pkg_app.c).
 */

/* The room kept given back: on a storage refusal the transaction is doomed, and that is the answer. */
static urdos_loaded given_back(urdos_area *package, urdos_loaded loaded)
{
    urdos_load_file_status trimmed = urdos_applet_rt_load_file_trim(package);

    if (trimmed == URDOS_LOAD_FILE_ERR_STORAGE) {
        return URDOS_LOADED_STORAGE;
    }
    return (trimmed == URDOS_LOAD_FILE_OK || loaded != URDOS_LOADED) ? loaded : URDOS_LOADED_REGISTRY;
}

urdos_loaded urdos_load_link(const urdos_load_target *t, uint32_t at, uint32_t size, const uint8_t *aid, uint8_t aid_len,
                             const uint8_t *sd_aid, uint8_t sd_aid_len, const uint8_t *hash, uint8_t digest[URDOS_SHA256_LEN],
                             urdos_load_file_record *entry, urdos_load_link_error *link_error)
{
    urdos_area_span k;

    memset(link_error, 0, sizeof(*link_error));
    memset(entry, 0, sizeof(*entry));
    k.area = t->package;
    k.start = at;
    k.size = size;
    /* GPCS v2.4 section C.2 (page 253): the digest of the Load File Data Block, "excluding tag 'C4' and its length". */
    if (!urdos_sha256_read(urdos_area_span_read, &k, size, digest)) {
        return given_back(t->package, URDOS_LOADED_REGISTRY);
    }
    if (hash != NULL && (t->hash_len == 0u || t->hash_len == URDOS_SHA256_LEN) && memcmp(hash, digest, URDOS_SHA256_LEN) != 0) {
        return given_back(t->package, URDOS_LOADED_HASH);
    }
    /*
     * UICCC-06: a hash of SHA-384 or SHA-512 computed as its length names it (GPCS v2.4 section C.2: "may either be
     * known implicitly or be automatically detected by the OPEN (e.g. based on the length of the LFDBH value)").
     */
    if (hash != NULL && t->hash_len != 0u && t->hash_len != URDOS_SHA256_LEN) {
        uint8_t longer[URDOS_SHA512_LEN];
        bool held = urdos_hash_read(t->hash_len, urdos_area_span_read, &k, size, longer);

        if (!held) {
            return given_back(t->package, URDOS_LOADED_REGISTRY);
        }
        if (memcmp(hash, longer, t->hash_len) != 0) {
            return given_back(t->package, URDOS_LOADED_HASH);
        }
    }
    /* The rest of the step is the runtime's (urdos/applet_rt.h urdos_applet_rt_load_file_link). */
    return urdos_applet_rt_load_file_link(t, at, size, aid, aid_len, sd_aid, sd_aid_len, entry, link_error);
}
