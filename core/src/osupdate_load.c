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
 * UrdOS: the OS update application, the eUICC's end of ESosup ("The ESosup interface delivers to the eUICC the
 * commands to perform the eUICC OS Update", SGP.21 v3.1 clause 4.2.21; its implementation "out of the scope").
 *
 * The OS Manager selects the application by its AID (urdos/osupdate.h) and sends the image in STORE DATA blocks
 * (GlobalPlatform Card Specification v2.4 clause 11.11, the data "Application dependent", P1 b5-b4 '00'). The
 * image is longer than one sequence of blocks '00' to 'FF' can carry (clause 11.11.2.2), so it comes in as many
 * sequences as it needs, each ending with a last block (P1 b8); the image is whole when its header's length is
 * in, and that octet has to come in a last block. The octets go into the stage slot of the region as they come;
 * the header is checked as soon as it is whole and the image refused at once when it is wrong. The image whole is
 * checked as the boot code will check it, and against the card's own EUM; an image that passes is armed (the
 * record says pending) and activated at the next start of the boot code. The status (SGP.21 v3.1 Table 39 OSUpd3:
 * "the eUICC OS Manager SHALL receive the status of the execution of the eUICC OS Update") and the identification
 * of the running image (SGP.25 v2.1 Annex A O.TOE_IDENTIFICATION) are read with GET DATA (clause 11.3).
 *
 * Who may load: anyone who can send the commands, as the eUICC OS Manager is a device application (SGP.21 v3.1 Annex
 * K.3). Only an image signed with a key of the boot code's is armed or run (O.AUTH-LOAD-UPDATE-IMAGE), and a refused or
 * half-loaded image changes nothing that runs: what the application writes is the slot that does not run, the carry and
 * the record's state.
 *
 * An image is armed only for an installed OS (the first OS is the boot code's to install), only under the key it
 * is bound to, never during a trial, and the same rule as the boot code's (urdos_osu_admit); a deletion order only
 * for this card (its EID) and this installation. An update without RETAIN has what its factory reset keeps put
 * aside first (urdos_osu_carry_write), with a seed for the card's random numbers drawn here from the card's own.
 *
 * Images and orders are held to the keys of now (urdos_osu_keys_now: the boot code's and the operational
 * key a rotation brought); a terminate is armed as a deletion is; a rotation, signed by the bound root,
 * is taken at once (urdos_osu_rotate), without a start of the boot code and without a reset.
 */
#include <string.h>

#include "osupdate_card.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"

static const uint8_t AID[URDOS_OSU_AID_LEN] = URDOS_OSU_AID;

/* STORE DATA and GET DATA, GPCS v2.4 Tables 11-88 and 11-27. */
#define INS_STORE_DATA 0xE2u
#define INS_GET_DATA 0xCAu
/* Table 11-89: b8 the last block, b1 "ISO case 4"; b7 to b2 are the encryption and structure indications and RFU. */
#define P1_LAST_BLOCK 0x80u
#define P1_CASE_4 0x01u

static urdos_osu_place *place_of(const urdos_card *card)
{
    return card->osu;
}

bool urdos_osu_attach(urdos_card *card, urdos_osu_place *place)
{
    if (place != NULL && (place->medium == NULL || !urdos_osu_medium_valid(place->medium))) {
        return false;
    }
    card->osu = place;
    if (place != NULL) {
        const urdos_osu_medium *medium = place->medium;

        memset(place, 0, sizeof(*place));
        place->medium = medium;
    }
    return true;
}

bool urdos_osu_supported(const urdos_card *card)
{
    return card->osu != NULL;
}

bool urdos_osu_running_version(const urdos_card *card, uint8_t version[URDOS_OSU_VERSION_LEN])
{
    urdos_osu_record record;

    if (card->osu == NULL || !urdos_osu_record_read(card->osu->medium, &record)) {
        return false;
    }
    memcpy(version, record.version, URDOS_OSU_VERSION_LEN);
    return true;
}

urdos_sw urdos_osu_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine)
{
    urdos_osu_place *place = place_of(card);
    const urdos_osu_medium *medium;

    *mine = false;
    /* The name whole, P2 '00' (first or only occurrence, GPCS v2.4 clause 11.9.2.2): there is one such application. */
    if (place == NULL || card->platform == NULL || cmd->p2 != 0x00u || cmd->data_len != URDOS_OSU_AID_LEN ||
        memcmp(cmd->data, AID, URDOS_OSU_AID_LEN) != 0) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    *mine = true;
    /*
     * File Control Information in the shape GPCS v2.4 Table 11-82 gives a domain's: '6F' with the AID in '84' and, in
     * 'A5', '9F65' "Maximum length of data field in command message", 255 (a short STORE DATA block).
     */
    resp->buf[0] = 0x6Fu;
    resp->buf[1] = (uint8_t)(2u + URDOS_OSU_AID_LEN + 6u);
    resp->buf[2] = 0x84u;
    resp->buf[3] = (uint8_t)URDOS_OSU_AID_LEN;
    memcpy(&resp->buf[4], AID, URDOS_OSU_AID_LEN);
    resp->buf[4u + URDOS_OSU_AID_LEN] = 0xA5u;
    resp->buf[5u + URDOS_OSU_AID_LEN] = 0x04u;
    resp->buf[6u + URDOS_OSU_AID_LEN] = 0x9Fu;
    resp->buf[7u + URDOS_OSU_AID_LEN] = 0x65u;
    resp->buf[8u + URDOS_OSU_AID_LEN] = 0x01u;
    resp->buf[9u + URDOS_OSU_AID_LEN] = 0xFFu;
    resp->len = (uint16_t)(10u + URDOS_OSU_AID_LEN);
    /* What another application selected on the channel had going ends, as a security domain's selection ends it (isdr.c). */
    if (card->isdr.collecting && card->isdr.channel == card->channel) {
        urdos_isdr_clear(card);
    }
    urdos_domain_session_end(card, card->channel);
    card->sel.application = (uint8_t)URDOS_APPLICATION_OS_UPDATE;
    card->sel.domain_platform = false;
    /* A new selection begins a new load: whatever an earlier one left in RAM is dropped. */
    medium = place->medium;
    {
        uint8_t last = place->last;

        memset(place, 0, sizeof(*place));
        place->medium = medium;
        place->last = last;
    }
    place->open = true;
    place->channel = card->channel;
    return URDOS_SW_OK;
}

bool urdos_osu_routes(const urdos_selection *selection)
{
    return selection->application == (uint8_t)URDOS_APPLICATION_OS_UPDATE;
}

bool urdos_osu_p3_is_le(uint8_t ins)
{
    return ins == INS_GET_DATA;
}

/* A load that ends: refused (the verdict kept for GET DATA) or finished. */
static urdos_sw end_load(urdos_osu_place *place, urdos_osu_verdict verdict)
{
    place->open = false;
    place->sequence = false;
    place->last = (uint8_t)verdict;
    switch (verdict) {
    case URDOS_OSU_OK:
        return URDOS_SW_OK;
    case URDOS_OSU_LENGTH:
        /* Table 11-90: "Not enough memory space": a payload the stage slot cannot take. */
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    case URDOS_OSU_READ:
    case URDOS_OSU_WRITE:
        /* The region failed, not the image: TS 102 221 v18.4 Table 10.10 '65 81', "Memory problem". */
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    default:
        /* Table 11-90: "Incorrect values in command data". */
        return URDOS_SW_INCORRECT_DATA;
    }
}

/* The program unit in RAM to the stage slot; the erase unit it begins is erased first (the octets come in order). */
static bool flush_unit(urdos_osu_place *place)
{
    const urdos_osu_medium *medium = place->medium;
    const urdos_flash *flash = medium->flash;
    uint32_t at = medium->slot_at[place->slot] + place->unit_at;

    if (!place->unit_used) {
        return true;
    }
    place->unit_used = false;
    if (place->unit_at % flash->erase_unit == 0u && !flash->erase(flash->ctx, at)) {
        return false;
    }
    return flash->program(flash->ctx, at, place->unit, flash->program_unit);
}

/* Octets of the slot from offset `at` on, through the program unit in RAM. */
static bool put_octets(urdos_osu_place *place, uint32_t at, const uint8_t *data, size_t len)
{
    uint32_t p = place->medium->flash->program_unit;

    while (len > 0u) {
        uint32_t base = at - at % p;
        uint32_t in = at % p;
        size_t n = (len < (size_t)(p - in)) ? len : (size_t)(p - in);

        if (place->unit_used && place->unit_at != base && !flush_unit(place)) {
            return false;
        }
        if (!place->unit_used) {
            memset(place->unit, 0xFF, p);
            place->unit_at = base;
            place->unit_used = true;
        }
        memcpy(&place->unit[in], data, n);
        at += (uint32_t)n;
        data += n;
        len -= n;
        if (in + n == p && !flush_unit(place)) {
            return false;
        }
    }
    return true;
}

/*
 * The slot a load writes, before anything is written: the one that does not run, and only for an installed
 * OS whose last update confirmed its start (the slot that does not run holds the trial's image until then).
 */
static urdos_osu_verdict target_slot(urdos_osu_place *place)
{
    urdos_osu_record record;

    if (!urdos_osu_record_read(place->medium, &record) || record.present == 0u) {
        return URDOS_OSU_NO_OS;
    }
    if (record.state == (uint8_t)URDOS_OSU_STATE_TRIAL || record.state == (uint8_t)URDOS_OSU_STATE_DELETING) {
        return URDOS_OSU_UNCONFIRMED;
    }
    place->slot = (uint8_t)(record.active ^ 1u);
    return URDOS_OSU_OK;
}

/* An armed update the boot code has not activated yet is no longer armed once the slot is written again. */
static bool disarm(const urdos_osu_medium *medium)
{
    urdos_osu_record record;

    if (!urdos_osu_record_read(medium, &record) || record.state != (uint8_t)URDOS_OSU_STATE_PENDING) {
        return true;
    }
    record.state = (uint8_t)URDOS_OSU_STATE_IDLE;
    record.flags = 0u;
    return urdos_osu_record_write(medium, &record);
}

/* The image whole: as the boot code will check it, then against the card's EUM and the OS's life, then armed. */
static urdos_osu_verdict finish(urdos_card *card, urdos_osu_place *place)
{
    const urdos_osu_medium *medium = place->medium;
    urdos_osu_source stage = urdos_osu_slot(medium, place->slot);
    urdos_osu_keys keys;
    urdos_osu_record record;
    urdos_osu_info info;
    urdos_osu_verdict verdict;
    uint8_t eid[16];
    uint8_t order[URDOS_OSU_ROTATE_HYBRID_LEN];
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    size_t eid_len = 0u;
    uint32_t floor;
    uint32_t order_len;

    if (!flush_unit(place)) {
        return URDOS_OSU_WRITE;
    }
    if (!urdos_osu_keys_now(medium, &keys)) {
        return URDOS_OSU_CHECK_FAILED;
    }
    record = keys.record;
    /* The running image's rollback version is a floor here too: the boot code raises the floor to it at every start. */
    floor = (record.rollback > record.floor) ? record.rollback : record.floor;
    verdict = urdos_osu_check(&stage, &keys.trust, floor, &info);
    if (verdict != URDOS_OSU_OK) {
        return verdict;
    }
    /*
     * INFOOS2, "the identification of the EUM which provides the eUICC OS Update" (SGP.21 v3.1 Table 40), held to the
     * card's own: the IIN is "The first 8 digits of the EID identifying the EUM issuing the eUICC" (SGP.22 v2.7 page 11).
     */
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &eid_len) || eid_len < URDOS_OSU_IIN_LEN ||
        memcmp(eid, info.iin, URDOS_OSU_IIN_LEN) != 0) {
        return URDOS_OSU_ISSUER;
    }
    order_len = urdos_osu_order_length_in(info.format, info.flags);
    if (order_len != 0u) {
        if (!stage.read(stage.ctx, stage.payload_at, order, order_len)) {
            return URDOS_OSU_READ;
        }
        /* The order names this card: its EID whole. */
        if (eid_len != URDOS_OSU_EID_LEN || memcmp(order, eid, URDOS_OSU_EID_LEN) != 0) {
            return URDOS_OSU_REPLAY;
        }
        verdict = urdos_osu_admit(&record, &info, order);
    } else {
        verdict = urdos_osu_admit(&record, &info, NULL);
    }
    if (verdict != URDOS_OSU_OK) {
        return verdict;
    }
    if (info.flags == URDOS_OSU_FLAG_TERMINATE && medium->lifecycle == NULL) {
        return URDOS_OSU_LIFECYCLE;
    }
    /* A rotation is taken here and now, one record written; nothing is armed. */
    if (info.flags == URDOS_OSU_FLAG_ROTATE) {
        return urdos_osu_rotate(medium, place->slot) ? URDOS_OSU_OK : URDOS_OSU_WRITE;
    }
    /* What the factory reset keeps, put aside before anything is armed; an order keeps nothing. */
    if (info.flags == 0u) {
        bool kept = urdos_card_random(card, seed, sizeof(seed)) == URDOS_SW_OK &&
                    urdos_osu_carry_write(medium, card->platform, seed, place->scratch);

        urdos_wipe(seed, sizeof(seed));
        if (!kept) {
            return URDOS_OSU_WRITE;
        }
    }
    record.state = (uint8_t)URDOS_OSU_STATE_PENDING;
    record.flags = info.flags;
    return urdos_osu_record_write(medium, &record) ? URDOS_OSU_OK : URDOS_OSU_WRITE;
}

static urdos_sw store_data(urdos_card *card, urdos_osu_place *place, const urdos_command *cmd)
{
    const urdos_osu_medium *medium = place->medium;
    const uint8_t *data = cmd->data;
    size_t len = cmd->data_len;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;

    /* Table 11-89: no encryption or structure indication, nothing in the RFU bits; b1 either way, no data is returned. */
    if ((cmd->p1 & (uint8_t)~(P1_LAST_BLOCK | P1_CASE_4)) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!place->open || card->channel != place->channel) {
        /* Nothing selected to load into on this channel, or a load that ended: select the application again. */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 11.11.2.2: "coded sequentially from '00' to 'FF'"; a sequence begins at '00'. */
    if (cmd->p2 != (uint8_t)(place->sequence ? place->block : 0u) || (place->sequence && place->block > 0xFFu)) {
        /* The load ends: a block is missing or came twice. GPCS v2.4 Table 11-10 '6A86' "Incorrect P1 P2". */
        (void)end_load(place, URDOS_OSU_ORDER);
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (place->total != 0u && len > place->total - place->received) {
        return end_load(place, URDOS_OSU_ORDER);
    }
    place->sequence = !last;
    place->block = (uint16_t)(cmd->p2 + 1u);
    /* The header first, into RAM: checked whole before anything of the image is written. */
    while (len > 0u && place->received < URDOS_OSU_HEADER_LEN) {
        place->header[place->received] = *data;
        place->received++;
        data++;
        len--;
        if (place->received == URDOS_OSU_HEADER_LEN) {
            urdos_osu_info info;
            urdos_osu_keys keys;
            urdos_osu_verdict verdict = urdos_osu_keys_now(medium, &keys)
                                            ? urdos_osu_header(place->header, &keys.trust, medium->slot_size - medium->payload_at, &info)
                                            : URDOS_OSU_CHECK_FAILED;

            if (verdict == URDOS_OSU_OK) {
                verdict = target_slot(place);
            }
            if (verdict != URDOS_OSU_OK) {
                return end_load(place, verdict);
            }
            /* The trailer of format 2 follows the payload into the slot. */
            place->total = URDOS_OSU_HEADER_LEN + info.payload_len + info.trailer_len;
            if (len > place->total - place->received) {
                return end_load(place, URDOS_OSU_ORDER);
            }
            if (!disarm(medium) || !put_octets(place, 0u, place->header, URDOS_OSU_HEADER_LEN)) {
                return end_load(place, URDOS_OSU_WRITE);
            }
        }
    }
    if (len > 0u) {
        uint32_t at = medium->payload_at + (place->received - URDOS_OSU_HEADER_LEN);

        if (!put_octets(place, at, data, len)) {
            return end_load(place, URDOS_OSU_WRITE);
        }
        place->received += (uint32_t)len;
    }
    if (place->total != 0u && place->received == place->total) {
        /* The image's last octet comes in a last block; one that does not leaves the sequence going nowhere. */
        return end_load(place, last ? finish(card, place) : URDOS_OSU_ORDER);
    }
    return URDOS_SW_OK;
}

static void put32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint8_t *put_tlv(uint8_t *p, uint8_t tag, const uint8_t *value, uint8_t len)
{
    p[0] = tag;
    p[1] = len;
    memcpy(&p[2], value, len);
    return p + 2u + len;
}

/* The status, 'FF70' with what the record and the last load say; the record read fresh from the region each time. */
static urdos_sw get_data(urdos_osu_place *place, const urdos_command *cmd, urdos_response *resp)
{
    urdos_osu_record record;
    uint8_t value[4];
    /* The template's length takes two octets ('81' and the length, ISO/IEC 8825-1 definite long form): 169 octets. */
    uint8_t *p = &resp->buf[4];

    if (((uint16_t)((uint16_t)cmd->p1 << 8) | cmd->p2) != URDOS_OSU_STATUS_TAG) {
        /* GPCS v2.4 Table 11-31: "Referenced data not found". */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    (void)urdos_osu_record_read(place->medium, &record);
    p = put_tlv(p, 0x80u, &record.state, 1u);
    p = put_tlv(p, 0x81u, &record.outcome, 1u);
    p = put_tlv(p, 0x82u, &record.verdict, 1u);
    p = put_tlv(p, 0x83u, record.version, URDOS_OSU_VERSION_LEN);
    p = put_tlv(p, 0x84u, record.previous, URDOS_OSU_VERSION_LEN);
    value[0] = (uint8_t)(record.rollback >> 24);
    value[1] = (uint8_t)(record.rollback >> 16);
    value[2] = (uint8_t)(record.rollback >> 8);
    value[3] = (uint8_t)record.rollback;
    p = put_tlv(p, 0x85u, value, 4u);
    value[0] = (uint8_t)(record.floor >> 24);
    value[1] = (uint8_t)(record.floor >> 16);
    value[2] = (uint8_t)(record.floor >> 8);
    value[3] = (uint8_t)record.floor;
    p = put_tlv(p, 0x86u, value, 4u);
    p = put_tlv(p, 0x87u, record.hash, URDOS_SHA256_LEN);
    p = put_tlv(p, 0x88u, &place->last, 1u);
    /* The OS's life, as the record has it. */
    p = put_tlv(p, 0x89u, &record.present, 1u);
    p = put_tlv(p, 0x8Au, &record.active, 1u);
    p = put_tlv(p, 0x8Bu, &record.tries, 1u);
    p = put_tlv(p, 0x8Cu, &record.reset, 1u);
    value[0] = (uint8_t)(record.installs >> 24);
    value[1] = (uint8_t)(record.installs >> 16);
    value[2] = (uint8_t)(record.installs >> 8);
    value[3] = (uint8_t)record.installs;
    p = put_tlv(p, 0x8Du, value, 4u);
    p = put_tlv(p, 0x8Eu, record.bound, URDOS_SHA256_LEN);
    /* The second tier. */
    put32_be(value, record.rotations);
    p = put_tlv(p, 0x8Fu, value, 4u);
    p = put_tlv(p, 0x90u, record.root, URDOS_SHA256_LEN);
    p = put_tlv(p, 0x91u, &record.key, 1u);
    put32_be(value, record.reset_floor);
    p = put_tlv(p, 0x92u, value, 4u);
    resp->buf[0] = (uint8_t)(URDOS_OSU_STATUS_TAG >> 8);
    resp->buf[1] = (uint8_t)URDOS_OSU_STATUS_TAG;
    resp->buf[2] = 0x81u;
    resp->buf[3] = (uint8_t)(p - &resp->buf[4]);
    resp->len = (uint16_t)(p - resp->buf);
    return URDOS_SW_OK;
}

urdos_sw urdos_osu_command(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_osu_place *place = place_of(card);
    urdos_cla cla = urdos_cla_decode(cmd->cla);

    if (place == NULL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* GPCS v2.4 Table 11-88: the image carries its own proof, so no session wraps the commands and none is opened. */
    if (cla.secure_messaging) {
        return URDOS_SW_SM_NOT_SUPPORTED;
    }
    switch (cmd->ins) {
    case INS_STORE_DATA:
        return store_data(card, place, cmd);
    case INS_GET_DATA:
        return get_data(place, cmd, resp);
    default:
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
}
