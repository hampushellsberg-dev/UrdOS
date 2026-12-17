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
 * UrdOS: key sets of the ISD-R, an UrdOS extension beyond
 * SGP.22 and SGP.32 (core/include/urdos/sd_isdr.h).
 */
#include <string.h>

#include "internal.h"
#include "urdos/sd_isdr.h"

#include "urdos/domain.h"
#include "urdos/isdr.h"
#include "urdos/ota_counter.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/wipe.h"

static const uint8_t ISD_R_AID[URDOS_SD_AID_LEN] = URDOS_ISD_R_AID;

/* TS 102 225 v19 Annex A.1: KIc is key '01' and KID key '02' of a key version; the AES key type of GPCS v2.4 Table 11-16. */
#define KEY_KIC 0u
#define KEY_KID 1u
/* TS 102 226 v19 clause 8.2.1.3.2.4: the MSL Parameter '01', "Minimum SPI1"; clause 8.2: integrity by a CC at least. */
#define MSL_MINIMUM_SPI1 0x01u
#define SPI1_CHECKSUM_CC 0x02u

bool urdos_sd_isdr_aid(const uint8_t *aid, uint8_t aid_len)
{
    return aid != NULL && aid_len == URDOS_SD_AID_LEN && memcmp(aid, ISD_R_AID, URDOS_SD_AID_LEN) == 0;
}

bool urdos_sd_isdr_is(const urdos_fs *fs, uint8_t index)
{
    urdos_sd sd;

    /* Index 0 is the ISD-A's on the platform's file system (core/src/internal.h URDOS_ISD_A_INDEX): never the ISD-R's. */
    return fs != NULL && index != URDOS_ISD_A_INDEX && index < URDOS_SD_MAX && urdos_sd_read(fs, index, &sd) &&
           urdos_sd_isdr_aid(sd.aid, sd.aid_len);
}

bool urdos_sd_isdr_find(const urdos_fs *fs, uint8_t *index)
{
    uint8_t i;

    for (i = (uint8_t)(URDOS_ISD_A_INDEX + 1u); fs != NULL && i < URDOS_SD_MAX; i++) {
        if (urdos_sd_isdr_is(fs, i)) {
            *index = i;
            return true;
        }
    }
    return false;
}

urdos_fs_error urdos_sd_isdr_make(urdos_fs *fs, uint8_t *index)
{
    static const uint8_t privileges[URDOS_PRIVILEGES_LEN] = URDOS_SD_ISDR_PRIVILEGES;
    urdos_sd sd;
    uint8_t i;

    if (fs == NULL || index == NULL) {
        return URDOS_FS_ERR_PARAMETER;
    }
    if (urdos_sd_isdr_find(fs, index)) {
        return URDOS_FS_OK;
    }
    /* The first index no domain holds, after the ISD-A's: the ISD-A's own is kept for it whether or not it was made. */
    for (i = (uint8_t)(URDOS_ISD_A_INDEX + 1u); i < URDOS_SD_MAX && urdos_sd_read(fs, i, &sd); i++) {
    }
    if (i == URDOS_SD_MAX) {
        return URDOS_FS_ERR_FULL;
    }
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = URDOS_SD_AID_LEN;
    memcpy(sd.aid, ISD_R_AID, URDOS_SD_AID_LEN);
    memcpy(sd.privileges, privileges, sizeof(privileges));
    /* SGP.22 v2.7 clause 2.4.3: "installed and personalized by the EUM", "associated with itself". */
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = i;
    *index = i;
    return urdos_sd_create(fs, i, &sd);
}

bool urdos_sd_isdr_keyed(const urdos_card *card)
{
    uint8_t index = 0u;

    return card != NULL && card->platform != NULL && urdos_sd_isdr_find(&card->platform->fs, &index);
}

bool urdos_sd_isdr_selected(const urdos_selection *sel)
{
    return sel != NULL && sel->application == (uint8_t)URDOS_APPLICATION_ISD_R && sel->domain_platform;
}

/* ---- SCP80 at the ISD-R's TAR ---- */

static const urdos_rfm_receiver *isdr_receiver(const urdos_ota_receiver *self)
{
    return (const urdos_rfm_receiver *)self;
}

/* Its key sets are its own, on the platform's file system: KIc key '01', KID key '02', AES only. */
static bool isdr_keys(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, urdos_ota_keys *out)
{
    urdos_sd_keyset set;
    bool found;

    memset(out, 0, sizeof(*out));
    found = card->platform != NULL && urdos_sd_keyset_read(&card->platform->fs, isdr_receiver(self)->key_domain, version, &set);
    /* AES or triple DES keys, as every SCP80 key set (core/src/rfm.c urdos_ota_keys_from_set). */
    urdos_ota_keys_from_set(found ? &set : NULL, out);
    urdos_wipe(&set, sizeof(set));
    return found;
}

/*
 * The counter of the key version (TS 102 225 v19 clause 5.1.4, Annex A.1), per TAR as
 * every counter is (urdos/ota_counter.h). The ISD-R with its record is a domain of
 * the eUICC's level as the ISD-A is: holder URDOS_OTA_HOLDER_PLATFORM, the record's
 * index, its TAR '00 00 01'. So its counters are an object of its own on the
 * platform's file system, never the ISD-A's (index 0) or a profile's; their first
 * value is its key set's counter (the image's counter= line), and a key set cleared
 * or the record removed takes them with it (core/src/sd.c), as for every domain; the
 * object is made with the record (urdos_sd_isdr_make through urdos_sd_create).
 */
static void isdr_counter_ref(const urdos_ota_receiver *self, uint8_t version, urdos_ota_counter_ref *ref)
{
    ref->holder = (uint8_t)URDOS_OTA_HOLDER_PLATFORM;
    ref->domain = isdr_receiver(self)->key_domain;
    memcpy(ref->tar, self->tar, 3u);
    ref->version = version;
}

static bool isdr_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ota_counter_ref ref;

    isdr_counter_ref(self, version, &ref);
    return urdos_ota_counter_read(card, &ref, value);
}

static bool isdr_set_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ota_counter_ref ref;

    isdr_counter_ref(self, version, &ref);
    return urdos_ota_counter_write(card, &ref, value);
}

static void isdr_process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer,
                         uint16_t cap, uint16_t *answer_len)
{
    const urdos_rfm_receiver *r = isdr_receiver(self);

    urdos_rfm_run_platform_domain(card, &r->instance, r->base.tar, r->key_domain, message, len, answer, cap, answer_len);
}

bool urdos_sd_isdr_receiver_find(urdos_card *card, const uint8_t tar[3], urdos_rfm_receiver *out)
{
    static const uint8_t ISD_R_TAR[3] = URDOS_SD_ISDR_TAR;
    uint8_t index = 0u;
    uint16_t slot = 0u;
    bool enabled = false;
    urdos_sd sd;

    memset(out, 0, sizeof(*out));
    /* An enabled profile (the default file system of SGP.22 v2.7 clause 3.4.3 has files but no subscription). */
    if (card == NULL || card->platform == NULL || !urdos_platform_current(card->platform, &slot, &enabled) || !enabled ||
        memcmp(tar, ISD_R_TAR, sizeof(ISD_R_TAR)) != 0 ||
        !urdos_sd_isdr_find(&card->platform->fs, &index) || !urdos_sd_read(&card->platform->fs, index, &sd) ||
        !urdos_domain_selectable(sd.life_cycle)) {
        return false;
    }
    out->instance.aid_len = sd.aid_len;
    memcpy(out->instance.aid, sd.aid, sd.aid_len);
    out->instance.sd = index;
    out->instance.tar_count = 1u;
    memcpy(out->instance.tars[0], tar, 3u);
    /* No install parameters: the floor of TS 102 226 v19 clause 8.2, integrity by a CC. */
    out->instance.msl = SPI1_CHECKSUM_CC;
    out->domain = true;
    /* Its own keys open the packet, and the string is trusted: the receiving entity is the target (clause 6.1 NOTE). */
    out->key_domain = index;
    out->trusted = true;
    memcpy(out->base.tar, tar, 3u);
    out->base.msl_len = 2u;
    out->base.msl[0] = MSL_MINIMUM_SPI1;
    out->base.msl[1] = out->instance.msl;
    out->base.keys = isdr_keys;
    out->base.counter = isdr_counter;
    out->base.set_counter = isdr_set_counter;
    out->base.process = isdr_process;
    return true;
}
