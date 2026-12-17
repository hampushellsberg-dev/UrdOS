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
 * UrdOS tests: the store's first public format, version 3, kept across firmware updates.
 *
 * tests/data/store-v3 holds byte images of a card's flash, made once by the core's own creation functions (the
 * store's format, the platform's, the image tool's provisioning of tests/data/store-v3/card.prov, the eUICC's
 * identity) on the three geometries of the store's power-cut suite (tests/test_store.c), ciphered and tagged under
 * the workstation's test key as the workstation card keeps its store (design row C25), and once more on the Pico
 * 2's geometry in clear, as the board keeps its store until it is sealed. tools/store_v3_images.py remakes them
 * (`urdos-store-v3 --make`); the gate never does. Each image has its listing beside it (everything the card holds,
 * read through the card's own functions as they were when the images were made) and its SHA-256 in sha256.txt.
 *
 * With the build under test, for each image: its octets are the frozen ones (SHA-256); the store mounts without a write,
 * in version 3, with no page found forged and no memory failure; the platform and the profile's file system mount on it;
 * every item reads back as the listing has it, and the ones a firmware update must keep are read again here by value
 * through the core's functions (the EID, the eUICC's private keys, the seed, the profile's record, its files, PINs, the
 * counters, the BER-TLV file, the security domain's key sets and the ISD-R's). Then writes go on on the old image: card
 * transactions through the platform, with the power cut at each flash operation they make, in the flash model's three
 * styles, a second cut while the card writes on, and a start after it: the store holds the state before or after the cut
 * transaction, never another, and the card reads back as it was.
 *
 * The test refuses a build whose store makes another version than 3 (URDOS_STORE_VERSION) unless that build declares its
 * migration from version 3 (URDOS_STORE_MIGRATES_FROM_3, urdos/store.h): a later format brings a migration and keeps
 * these images.
 *
 * Usage: urdos-store-v3 <tests/data/store-v3>              the test
 *        urdos-store-v3 --make <card.prov> <folder>       the images and their listings, made new (tools/store_v3_images.py)
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../ports/pico2/board.h"
#include "check.h"
#include "flash_model.h"
#include "package.h"
#include "provision.h"
#include "store_cipher.h"
#include "urdos/crypto.h"
#include "urdos/fs.h"
#include "urdos/platform.h"
#include "urdos/random.h"
#include "urdos/store.h"
#include "urdos/tx.h"

int urdos_test_failures;
int urdos_test_checks;

/* The format these images are of. A build of another (URDOS_STORE_VERSION) has to declare its migration from it. */
#define FROZEN_VERSION 3u
/* The logical pages of the Pico 2's store in format 3 (ports/pico2/board.h PICO2_STORE_SIZE). */
#define PICO2_LOGICAL_V3 3039u
#if URDOS_STORE_VERSION == FROZEN_VERSION || defined(URDOS_STORE_MIGRATES_FROM_3)
#define MIGRATION_OR_SAME true
#else
#define MIGRATION_OR_SAME false
#endif

/* The platform every image carries (frozen with the images): its room, first units, nodes, objects, slots, reserve. */
static const urdos_platform_shape SHAPE = { 24u, 2u, 24u, 48u, 2u, 0u };
/* Units of the platform's storage: the store's logical octets over the platform's unit, the same on every image. */
#define PLATFORM_PAGES 48u
#define DEFAULT_SLOT 1u

typedef struct {
    const char *name;    /* the files' name in tests/data/store-v3 */
    const char *what;
    uint16_t program_unit;
    uint32_t erase_unit;
    uint32_t units;
    bool tagged;         /* the workstation's cipher and tag; else in clear */
    uint32_t unit;       /* the platform's unit: one page's content at 256 octets, 57 pages' at 32 */
    uint16_t logical;    /* the store's logical pages: PLATFORM_PAGES units of the platform */
    unsigned rounds;     /* rounds of the card's transactions written on after the mount, each cut at every operation */
} frozen_image;

/*
 * The geometries of tests/test_store.c's power-cut suite, each flash just large enough for its logical pages
 * (urdos_store_max_logical_pages: two copies of each, the commit page, two erase units and the slack), so that the
 * card's making went round the ring and cleaning stands ahead of the writer.
 */
static const frozen_image IMAGES[] = {
    { "page32-erase32-tagged", "erase unit of one page", 32u, 32u, 5483u, true, 228u, 2736u, 1u },
    { "page32-erase256-tagged", "erase unit of eight pages", 32u, 256u, 688u, true, 228u, 2736u, 1u },
    { "page256-erase4096-tagged", "pages of 256 bytes, sectors of 4096", 256u, 4096u, 10u, true, 228u, 48u, 3u },
    { "page256-erase4096-clear", "pages of 256 bytes, sectors of 4096, in clear", 256u, 4096u, 10u, false, 236u, 48u, 3u },
};
#define IMAGE_COUNT (sizeof(IMAGES) / sizeof(IMAGES[0]))

#define LOGICAL_MAX 2736u
#define STORE_MAX (PLATFORM_PAGES * 236u)
_Static_assert(FLASH_MODEL_BYTES >= 5504u * 32u, "the flash model holds the largest image");
_Static_assert(FLASH_MODEL_UNITS >= 5483u, "the flash model counts the erases of the image with the most units");

/* The card's transactions written on after a mount: six a round. */
#define TXN_KINDS 6u
#define ROUNDS_MAX 3u
#define TXN_MAX (TXN_KINDS * ROUNDS_MAX)

static flash_model flash;
static uint8_t frozen[FLASH_MODEL_BYTES];
static uint16_t map[2u * LOGICAL_MAX];
static urdos_store store;
static urdos_platform platform;
static uint16_t platform_table[64];
static uint8_t platform_bits[16];
static urdos_profile profile;
static uint16_t profile_table[64];
static urdos_fs fs;
static urdos_profile fallback;
static uint16_t fallback_table[8];
static urdos_fs fallback_fs;

/* ---- the identity of the eUICC the images hold: test values (SGP.26's test EUM range, fills for the rest) ---- */

/* SGP.02 v4.2 clause 2.2.2: the EUM's 89049032, UrdOS's platform 85820 and format 00001, individual number 3, check digits 41. */
static const uint8_t EID[16] = { 0x89, 0x04, 0x90, 0x32, 0x85, 0x82, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x41 };
static const char DP_ADDRESS[] = "smdp.example.test";
static const char DS_ADDRESS[] = "ds.example.test";
/* The seed of card.prov's seed line, which the provisioning puts into the platform. */
static const uint8_t SEED[32] = { 0x5C, 0x7A, 0x0E, 0x31, 0xD2, 0x89, 0x4B, 0x6F, 0x10, 0xA3, 0xE8, 0xC7, 0x95, 0x2D, 0x46, 0xB0,
                                  0xF8, 0x1C, 0x3E, 0x6A, 0x0B, 0x9D, 0x24, 0x57, 0xC8, 0x3F, 0x11, 0xE0, 0x9A, 0x6D, 0x2B, 0x74 };
#define CERT_EUM_LEN 304u
#define CERT_EUICC_LEN 284u
#define CERT_FILL(eum, curve) ((uint8_t)(0xA0u + 2u * ((curve) - 1u) + ((eum) ? 1u : 0u)))
#define SK_FILL(curve) ((uint8_t)(0x60u + (curve)))

static urdos_platform_memory memory(void)
{
    urdos_platform_memory m = { platform_table, (uint16_t)(sizeof(platform_table) / sizeof(platform_table[0])), platform_bits,
                                (uint16_t)sizeof(platform_bits) };

    return m;
}

static urdos_platform_item cert_item(bool eum, uint8_t curve)
{
    return (curve == 1u) ? (eum ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUICC_NIST)
                         : (eum ? URDOS_PLATFORM_CERT_EUM_BRP : URDOS_PLATFORM_CERT_EUICC_BRP);
}

/* A certificate's octets as the image holds them: '30 82' and the length of what follows, then its fill. */
static uint16_t cert_octets(bool eum, uint8_t curve, uint8_t *out)
{
    uint16_t len = eum ? (uint16_t)CERT_EUM_LEN : (uint16_t)CERT_EUICC_LEN;

    out[0] = 0x30u;
    out[1] = 0x82u;
    out[2] = (uint8_t)((len - 4u) >> 8);
    out[3] = (uint8_t)(len - 4u);
    memset(&out[4], CERT_FILL(eum, curve), (size_t)len - 4u);
    return len;
}

/* The CI keys of both curves: the curve, 20 octets of key identifier, the point '04' X Y. */
static void ci_keys(uint8_t *ci)
{
    uint8_t curve;

    memset(ci, 0, 2u * URDOS_PLATFORM_CI_RECORD);
    for (curve = 1u; curve <= 2u; curve++) {
        uint8_t *record = &ci[(curve - 1u) * URDOS_PLATFORM_CI_RECORD];

        record[0] = curve;
        record[1] = 20u;
        memset(&record[2], 0xC0 + curve, 20u);
        record[22] = 0x04u;
        memset(&record[23], 0x50 + curve, 64u);
    }
}

static bool identity_put(void)
{
    uint8_t octets[CERT_EUM_LEN];
    uint8_t ci[2u * URDOS_PLATFORM_CI_RECORD];
    uint8_t curve;
    bool ok = urdos_tx_begin(&platform.tx) && urdos_platform_put(&platform, URDOS_PLATFORM_EID, EID, sizeof(EID)) == URDOS_PLATFORM_OK;

    for (curve = 1u; curve <= 2u; curve++) {
        unsigned eum;

        for (eum = 0u; eum < 2u; eum++) {
            uint16_t len = cert_octets(eum != 0u, curve, octets);

            ok = ok && urdos_platform_put(&platform, cert_item(eum != 0u, curve), octets, len) == URDOS_PLATFORM_OK;
        }
        memset(octets, SK_FILL(curve), URDOS_PLATFORM_KEY_LEN);
        ok = ok && urdos_platform_key_put(&platform, curve, octets) == URDOS_PLATFORM_OK;
    }
    ci_keys(ci);
    ok = ok && urdos_platform_put(&platform, URDOS_PLATFORM_CI_KEYS, ci, sizeof(ci)) == URDOS_PLATFORM_OK &&
         urdos_platform_put(&platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, (const uint8_t *)DP_ADDRESS, strlen(DP_ADDRESS)) == URDOS_PLATFORM_OK &&
         urdos_platform_put(&platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, (const uint8_t *)DP_ADDRESS, strlen(DP_ADDRESS)) ==
             URDOS_PLATFORM_OK &&
         urdos_platform_put(&platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, (const uint8_t *)DS_ADDRESS, strlen(DS_ADDRESS)) == URDOS_PLATFORM_OK;
    if (!ok) {
        urdos_tx_abort(&platform.tx);
        return false;
    }
    return urdos_tx_commit(&platform.tx);
}

/* ---- the card on a flash ---- */

static void flash_for(const frozen_image *im)
{
    flash_model_init(&flash, im->erase_unit * im->units, im->program_unit, im->erase_unit);
    flash.api.cipher = im->tagged ? &urdos_host_store_cipher : NULL;
}

static uint16_t profile_room(const frozen_image *im)
{
    return (uint16_t)(PLATFORM_PAGES - urdos_platform_boot_units(im->unit, SHAPE.room) - SHAPE.first);
}

static void card_close(void)
{
    if (fallback.open) {
        urdos_platform_profile_close(&fallback);
    }
    if (profile.open) {
        urdos_platform_profile_close(&profile);
    }
    memset(&platform, 0, sizeof(platform));
    memset(&profile, 0, sizeof(profile));
    memset(&fallback, 0, sizeof(fallback));
    memset(&fs, 0, sizeof(fs));
    memset(&fallback_fs, 0, sizeof(fallback_fs));
}

/* The store mounted, then the platform, the profile of slot 0 and the default file system, as a start of the card does. */
static bool card_open(const frozen_image *im)
{
    urdos_platform_memory m = memory();

    card_close();
    if (urdos_store_mount(&store, &flash.api, map, im->logical) != URDOS_STORE_OK) {
        return false;
    }
    return urdos_platform_mount(&platform, urdos_store_storage(&store), im->unit, &m) == URDOS_PLATFORM_OK &&
           urdos_platform_profile_open(&platform, 0u, &profile, profile_table, (uint16_t)(sizeof(profile_table) / sizeof(profile_table[0]))) ==
               URDOS_PLATFORM_OK &&
           urdos_fs_mount(&fs, &profile.slice.storage) == URDOS_FS_OK &&
           (urdos_platform_profile_bind(&profile, &fs), true) &&
           urdos_platform_profile_open(&platform, DEFAULT_SLOT, &fallback, fallback_table, (uint16_t)(sizeof(fallback_table) / sizeof(fallback_table[0]))) ==
               URDOS_PLATFORM_OK &&
           urdos_fs_mount(&fallback_fs, &fallback.slice.storage) == URDOS_FS_OK && (urdos_platform_profile_bind(&fallback, &fallback_fs), true);
}

/*
 * The card made as urdos-mkimage --flash makes it (ports/host/mkimage.c, slot.c), on this geometry, with the frozen shape:
 * the store formatted, the platform with its default file system in the last slot and slot 0's profile, the script, the
 * identity, the ISD-R's key lines, the profile described and enabled.
 */
static bool card_make(const frozen_image *im, const char *script)
{
    urdos_platform_memory m = memory();
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    urdos_node ef;

    card_close();
    flash_for(im);
    if (urdos_store_format(&store, &flash.api, map, im->logical) != URDOS_STORE_OK ||
        urdos_store_size(&store) != PLATFORM_PAGES * im->unit ||
        urdos_platform_format(&platform, urdos_store_storage(&store), im->unit, &SHAPE, &m) != URDOS_PLATFORM_OK) {
        fprintf(stderr, "%s: the store or the platform is not made\n", im->name);
        return false;
    }
    if (!urdos_tx_begin(&platform.tx) ||
        urdos_platform_default_create(&platform, DEFAULT_SLOT, &fallback, fallback_table, (uint16_t)(sizeof(fallback_table) / sizeof(fallback_table[0])),
                                      &fallback_fs) != URDOS_PLATFORM_OK ||
        !urdos_tx_commit(&platform.tx)) {
        fprintf(stderr, "%s: the default file system is not made\n", im->name);
        return false;
    }
    urdos_platform_profile_close(&fallback);
    if (!urdos_tx_begin(&platform.tx) || urdos_platform_profile_create(&platform, 0u, profile_room(im)) != URDOS_PLATFORM_OK ||
        !urdos_tx_commit(&platform.tx) ||
        urdos_platform_profile_open(&platform, 0u, &profile, profile_table, (uint16_t)(sizeof(profile_table) / sizeof(profile_table[0]))) !=
            URDOS_PLATFORM_OK) {
        fprintf(stderr, "%s: the profile's slot is not made\n", im->name);
        return false;
    }
    if (host_provision(script, &fs, &profile.slice.storage, stderr, &platform) != 0 || !identity_put() ||
        host_provision_isda(script, &platform, stderr) != 0) {
        fprintf(stderr, "%s: the card is not made\n", im->name);
        return false;
    }
    ef = urdos_fs_child(&fs, urdos_fs_mf(&fs), 0x2FE2u);
    if (ef == URDOS_NODE_NONE || !urdos_fs_read(&fs, ef, 0u, iccid, sizeof(iccid)) || !urdos_tx_begin(&platform.tx) ||
        urdos_platform_profile_describe(&platform, 0u, iccid, 2u, 0u) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_preinstalled(&platform, 0u) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_set_state(&platform, 0u, URDOS_PROFILE_ENABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&platform.tx)) {
        fprintf(stderr, "%s: the profile is not enabled\n", im->name);
        return false;
    }
    return true;
}

/*
 * The card's life before its image was taken: transactions that rewrite EF.SMSP's record and now and then the default
 * SM-DP+ address, until the flash has been programmed twice over, so that the image is of a ring that went round (its
 * cleaning moved the pages nobody rewrote, and garbage lies between them); then one transaction that leaves both as
 * check_kept reads them, whatever the count was.
 */
#define HISTORY_MAX 4000u
static const uint8_t SMSP_AFTER[28] = { 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED,
                                        0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB };

static bool history_txn(unsigned h, bool last)
{
    static const uint8_t USIM[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    uint8_t data[sizeof(SMSP_AFTER)];
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node adf = urdos_fs_next_adf(&fs, URDOS_NODE_NONE);
    char address[32];
    int n = last ? snprintf(address, sizeof(address), "%s", DP_ADDRESS) : snprintf(address, sizeof(address), "h%u.example.test", h);
    unsigned i;
    bool ok;

    if (adf == URDOS_NODE_NONE || urdos_fs_df_name(&fs, adf, name) != sizeof(USIM) || memcmp(name, USIM, sizeof(USIM)) != 0 || n <= 0) {
        return false;
    }
    for (i = 0u; i < sizeof(data); i++) {
        data[i] = last ? SMSP_AFTER[i] : (uint8_t)(h + 3u * i);
    }
    if (!urdos_tx_begin(&platform.tx)) {
        return false;
    }
    ok = urdos_fs_write_record(&fs, urdos_fs_child(&fs, adf, 0x6F42u), 1u, data) &&
         (!(last || h % 4u == 0u) ||
          urdos_platform_put(&platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, (const uint8_t *)address, (size_t)n) == URDOS_PLATFORM_OK);
    if (!ok) {
        urdos_tx_abort(&platform.tx);
        return false;
    }
    return urdos_tx_commit(&platform.tx);
}

/*
 * The pages the writer has before cleaning has to move a current page, as a start counts them: what is left of its unit,
 * and the units after it up to the first that holds a page the map names (core/src/store.c mount_pass, free_pages).
 */
static uint32_t pages_ahead(void)
{
    static bool holds[FLASH_MODEL_UNITS];
    uint32_t ahead = (uint32_t)(store.per_unit - store.head_page);
    uint16_t step;
    uint16_t lpn;

    memset(holds, 0, sizeof(holds));
    for (lpn = 0u; lpn < store.logical_pages; lpn++) {
        if (map[lpn] != URDOS_STORE_NO_PAGE && map[lpn] / store.per_unit < FLASH_MODEL_UNITS) {
            holds[map[lpn] / store.per_unit] = true;
        }
    }
    for (step = 1u; step < store.units; step++) {
        if (holds[(store.head_unit + step) % store.units]) {
            return ahead;
        }
        ahead += store.per_unit;
    }
    return ahead;
}

/*
 * Pages ahead of the writer at which the history stops: fewer than the transactions written on in test_cuts program, so
 * that cleaning moves pages of the old image among the cuts; more than cleaning keeps free (the slack, a unit and two).
 */
#define HISTORY_STOP 48u

static bool card_history(const frozen_image *im)
{
    unsigned h;

    for (h = 0u; h < HISTORY_MAX; h++) {
        if (flash.programs >= 2ul * store.pages && pages_ahead() < HISTORY_STOP) {
            if (!history_txn(h, true)) {
                break;
            }
            if (pages_ahead() < HISTORY_STOP) {
                fprintf(stderr, "%s: %u transactions of history, %lu pages ahead of the writer\n", im->name, h + 1u, (unsigned long)pages_ahead());
                return true;
            }
            continue;
        }
        if (!history_txn(h, false)) {
            break;
        }
    }
    fprintf(stderr, "%s: the card's history is refused at transaction %u, or did not end before cleaning\n", im->name, h);
    return false;
}

/* ---- the listing: everything the card holds, one line each ---- */

static void hex_out(FILE *out, const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        fprintf(out, "%02X", data[i]);
    }
}

/* The platform's items' file identifiers (urdos/platform.h URDOS_PLATFORM_ITEMS), in the list's order. */
#define ITEM_FID_OF(name, fid, most) (uint16_t)(fid),
static const uint16_t ITEM_FID[URDOS_PLATFORM_ITEM_COUNT] = { URDOS_PLATFORM_ITEMS(ITEM_FID_OF) };
#undef ITEM_FID_OF

static void listing(const frozen_image *im, FILE *out)
{
    static uint8_t item[4096];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    uint16_t slot;
    unsigned k;

    fprintf(out, "store version %u header %u content %u logical %u pages %u units %u\n", (unsigned)store.version, (unsigned)store.header,
            (unsigned)store.content, (unsigned)store.logical_pages, (unsigned)store.pages, (unsigned)store.units);
    fprintf(out, "platform unit %lu pages %u boot %u room %u first %u nodes %u objects %u slots %u reserve %u\n", (unsigned long)platform.unit,
            (unsigned)platform.pages, (unsigned)platform.boot, (unsigned)platform.shape.room, (unsigned)platform.shape.first,
            (unsigned)platform.shape.nodes, (unsigned)platform.shape.objects, (unsigned)platform.shape.slots, (unsigned)platform.shape.reserve);
    (void)im;
    for (slot = 0u; slot < platform.shape.slots; slot++) {
        urdos_profile_about about;
        uint8_t state = 0u;
        uint16_t room = 0u;

        if (!urdos_platform_profile_info(&platform, slot, &state, &room)) {
            fprintf(out, "slot %u: none\n", (unsigned)slot);
            continue;
        }
        fprintf(out, "slot %u: state %u room %u", (unsigned)slot, (unsigned)state, (unsigned)room);
        if (urdos_platform_profile_about(&platform, slot, &about)) {
            fprintf(out, " described %u class %u ppr %u resume %u preinstalled %u iccid ", about.described ? 1u : 0u, (unsigned)about.profile_class,
                    (unsigned)about.ppr, about.resume ? 1u : 0u, about.preinstalled ? 1u : 0u);
            hex_out(out, about.iccid, sizeof(about.iccid));
            fprintf(out, " aid ");
            hex_out(out, about.aid, sizeof(about.aid));
        }
        fprintf(out, "\n");
    }
    for (k = 0u; k < (unsigned)URDOS_PLATFORM_ITEM_COUNT; k++) {
        size_t len = 0u;

        /* By its file identifier, which the flash holds, not by its place in the list, which a new item moves. */
        if (urdos_platform_get(&platform, (urdos_platform_item)k, item, sizeof(item), &len)) {
            fprintf(out, "item %04X: ", (unsigned)ITEM_FID[k]);
            hex_out(out, item, len);
            fprintf(out, "\n");
        }
    }
    for (k = 1u; k <= 2u; k++) {
        if (urdos_platform_key_get(&platform, (uint8_t)k, key)) {
            fprintf(out, "key %u: ", k);
            hex_out(out, key, sizeof(key));
            fprintf(out, "\n");
        }
    }
    if (urdos_platform_seed_get(&platform, seed)) {
        fprintf(out, "seed: ");
        hex_out(out, seed, sizeof(seed));
        fprintf(out, "\n");
    }
    fprintf(out, "-- the platform's file system\n");
    host_list(&platform.fs, out);
    fprintf(out, "-- the profile of slot 0\n");
    host_list(&fs, out);
    fprintf(out, "-- the default file system\n");
    host_list(&fallback_fs, out);
}

/* The listing of the card as it is, in memory; NULL when it cannot be made. The caller frees it. */
static char *listing_now(const frozen_image *im, size_t *len)
{
    char *text = NULL;
    FILE *out = open_memstream(&text, len);

    if (out == NULL) {
        return NULL;
    }
    listing(im, out);
    if (fclose(out) != 0) {
        free(text);
        return NULL;
    }
    return text;
}

/* ---- files ---- */

static char *read_file(const char *path, size_t *len)
{
    FILE *file = fopen(path, "rb");
    char *data;
    long size;

    if (file == NULL || fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < 0 || fseek(file, 0, SEEK_SET) != 0) {
        if (file != NULL) {
            fclose(file);
        }
        return NULL;
    }
    data = malloc((size_t)size + 1u);
    if (data == NULL || fread(data, 1u, (size_t)size, file) != (size_t)size) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    data[size] = '\0';
    *len = (size_t)size;
    return data;
}

static bool write_file(const char *path, const void *data, size_t len)
{
    FILE *file = fopen(path, "wb");
    bool ok = file != NULL && fwrite(data, 1u, len, file) == len;

    return (file != NULL && fclose(file) == 0) && ok;
}

static void path_of(char *path, size_t cap, const char *folder, const char *name, const char *suffix)
{
    snprintf(path, cap, "%s/%s%s", folder, name, suffix);
}

/* The SHA-256 sha256.txt gives a file ("<64 hex digits>  <name>" lines), into `want`; false when it names none. */
static bool listed_sum(const char *sums, const char *name, uint8_t want[URDOS_SHA256_LEN])
{
    const char *line = sums;
    size_t name_len = strlen(name);
    unsigned lines = 0u;

    while (line != NULL && *line != '\0' && lines < 64u) {
        const char *end = strchr(line, '\n');
        size_t len = (end != NULL) ? (size_t)(end - line) : strlen(line);

        lines++;
        if (len == 66u + name_len && line[64] == ' ' && line[65] == ' ' && memcmp(&line[66], name, name_len) == 0) {
            unsigned i;

            for (i = 0u; i < URDOS_SHA256_LEN; i++) {
                unsigned octet;

                if (sscanf(&line[2u * i], "%2x", &octet) != 1) {
                    return false;
                }
                want[i] = (uint8_t)octet;
            }
            return true;
        }
        line = (end != NULL) ? end + 1 : NULL;
    }
    return false;
}

static bool sum_holds(const char *sums, const char *name, const void *data, size_t len)
{
    uint8_t want[URDOS_SHA256_LEN];
    uint8_t have[URDOS_SHA256_LEN];

    return listed_sum(sums, name, want) && urdos_sha256((const uint8_t *)data, len, have) && memcmp(want, have, sizeof(have)) == 0;
}

/* ---- the items a firmware update keeps, read by value ---- */

static urdos_node usim_of(const urdos_fs *f)
{
    static const uint8_t USIM[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    urdos_node adf = URDOS_NODE_NONE;
    unsigned n;

    for (n = 0u; n < 16u; n++) {
        uint8_t name[URDOS_DF_NAME_MAX];

        adf = urdos_fs_next_adf(f, adf);
        if (adf == URDOS_NODE_NONE) {
            return URDOS_NODE_NONE;
        }
        if (urdos_fs_df_name(f, adf, name) == sizeof(USIM) && memcmp(name, USIM, sizeof(USIM)) == 0) {
            return adf;
        }
    }
    return URDOS_NODE_NONE;
}

static bool file_is(const urdos_fs *f, urdos_node dir, uint16_t fid, const char *hex)
{
    uint8_t want[64];
    uint8_t have[64];
    size_t len = strlen(hex) / 2u;
    urdos_node ef = urdos_fs_child(f, dir, fid);
    size_t i;

    if (ef == URDOS_NODE_NONE || len > sizeof(want)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        unsigned octet;

        if (sscanf(&hex[2u * i], "%2x", &octet) != 1) {
            return false;
        }
        want[i] = (uint8_t)octet;
    }
    return urdos_fs_read(f, ef, 0u, have, len) && memcmp(have, want, len) == 0;
}

static bool record_is(const urdos_fs *f, urdos_node dir, uint16_t fid, uint8_t number, const uint8_t *want, size_t len)
{
    uint8_t have[256];
    urdos_node ef = urdos_fs_child(f, dir, fid);

    return ef != URDOS_NODE_NONE && urdos_fs_read_record(f, ef, number, have) && memcmp(have, want, len) == 0;
}

static bool pin_is(const urdos_fs *f, uint8_t kind, uint8_t ref, urdos_node dir, uint8_t left, uint8_t max, const char *value)
{
    urdos_pin_info info;
    urdos_pin pin = urdos_fs_pin_find(f, kind, ref, dir);

    return pin != URDOS_PIN_NONE && urdos_fs_pin_info(f, pin, &info) && info.context == dir && info.tries_left == left &&
           info.tries_max == max && memcmp(info.value, value, URDOS_PIN_VALUE_SIZE) == 0;
}

/* An object of the kind holds `pattern` somewhere in its octets, whatever its variant and owner. */
static bool object_holds(const urdos_fs *f, uint8_t kind, const uint8_t *pattern, size_t len)
{
    urdos_object object;

    for (object = 0u; object < f->object_count && object < URDOS_OBJECT_SLOTS; object++) {
        urdos_object_info info;
        uint8_t data[URDOS_OBJECT_SIZE_MAX];
        size_t at;

        if (!urdos_fs_object_info(f, object, &info) || info.kind != kind || !urdos_fs_object_read(f, object, data, info.size)) {
            continue;
        }
        for (at = 0u; at + len <= info.size; at++) {
            if (memcmp(&data[at], pattern, len) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* What the card was made with and no transaction below touches, read through the core's functions. */
static void check_kept(const char *what, bool fresh)
{
    static const uint8_t ACM_1[] = { 0x00, 0x01, 0x05 };
    static const uint8_t RECORD_ISDR_ENC[] = { 0x88, 0x10, 0x08, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
                                               0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F };
    static const uint8_t SCP03_DEK[] = { 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F };
    static const uint8_t MILENAGE_K[] = { 0x46, 0x5B, 0x5C, 0xE8, 0xB1, 0x99, 0xB4, 0x9F, 0xAA, 0x5F, 0x0A, 0x2E, 0xE2, 0x38, 0xA6, 0xBC };
    uint8_t octets[CERT_EUM_LEN];
    uint8_t have[CERT_EUM_LEN];
    uint8_t ci[2u * URDOS_PLATFORM_CI_RECORD];
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    urdos_profile_about about;
    urdos_node mf = urdos_fs_mf(&fs);
    urdos_node usim = usim_of(&fs);
    size_t len = 0u;
    uint8_t curve;
    int before = urdos_test_failures;

    CHECK(urdos_platform_get(&platform, URDOS_PLATFORM_EID, have, sizeof(have), &len) && len == sizeof(EID) && memcmp(have, EID, len) == 0);
    for (curve = 1u; curve <= 2u; curve++) {
        unsigned eum;

        for (eum = 0u; eum < 2u; eum++) {
            uint16_t want = cert_octets(eum != 0u, curve, octets);

            CHECK(urdos_platform_get(&platform, cert_item(eum != 0u, curve), have, sizeof(have), &len) && len == want &&
                  memcmp(have, octets, want) == 0);
        }
        memset(octets, SK_FILL(curve), URDOS_PLATFORM_KEY_LEN);
        CHECK(urdos_platform_key_get(&platform, curve, have) && memcmp(have, octets, URDOS_PLATFORM_KEY_LEN) == 0);
    }
    ci_keys(ci);
    CHECK(urdos_platform_get(&platform, URDOS_PLATFORM_CI_KEYS, have, sizeof(have), &len) && len == sizeof(ci) && memcmp(have, ci, len) == 0);
    CHECK(urdos_platform_get(&platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, have, sizeof(have), &len) && len == strlen(DS_ADDRESS) &&
          memcmp(have, DS_ADDRESS, len) == 0);
    CHECK(urdos_platform_seed_get(&platform, seed) && memcmp(seed, SEED, sizeof(SEED)) == 0);
    /* The profile: enabled, made with the card, its ICCID in its record; the default file system in its slot. */
    CHECK(urdos_platform_profile_about(&platform, 0u, &about) && about.state == URDOS_PROFILE_ENABLED && about.preinstalled &&
          about.described && about.profile_class == 2u);
    CHECK(memcmp(about.iccid, "\x98\x88\x02\x03\x00\x00\x00\x00\x30\x15", URDOS_PROFILE_ICCID_LEN) == 0);
    {
        uint8_t state = 0u;
        uint16_t room = 0u;

        CHECK(urdos_platform_profile_info(&platform, DEFAULT_SLOT, &state, &room) && state == URDOS_PROFILE_DEFAULT);
    }
    /* Its files: EF.ICCID, EF.DIR's first record, EF.IMSI, EF.AD, EF.SPN, the link of DF.TELECOM, DF.5GS's routing indicator. */
    CHECK(file_is(&fs, mf, 0x2FE2u, "98880203000000003015"));
    CHECK(usim != URDOS_NODE_NONE);
    CHECK(file_is(&fs, usim, 0x6F07u, "080910100000001032"));
    CHECK(file_is(&fs, usim, 0x6FADu, "00000002"));
    CHECK(file_is(&fs, usim, 0x6F46u, "015572644F532074657374FFFFFFFFFFFF"));
    CHECK(file_is(&fs, urdos_fs_child(&fs, mf, 0x7F10u), 0x6F3Bu, "11111111112222222222"));
    CHECK(file_is(&fs, urdos_fs_child(&fs, usim, 0x5FC0u), 0x4F0Au, "F0FFFFFF"));
    CHECK(record_is(&fs, mf, 0x2F00u, 1u, (const uint8_t *)"\x61\x12\x4F\x0C\xA0\x00\x00\x00\x87\x10\x02\xFF\x49\xFF\x05\x89", 16u));
    /* The BER-TLV EF: its two data objects. */
    CHECK(file_is(&fs, usim, 0x6FF0u, "8104123456789F2103AABBCC"));
    /* The PINs: PUK 81 with one of ten tries used, PIN 81 and the ADM keys untouched. */
    CHECK(pin_is(&fs, URDOS_SECRET_PUK, 0x81u, usim, 9u, 10u, "22222222"));
    CHECK(pin_is(&fs, URDOS_SECRET_PIN, 0x81u, usim, 3u, 3u, "9999\xFF\xFF\xFF\xFF"));
    CHECK(pin_is(&fs, URDOS_SECRET_PIN, 0x0Au, mf, 10u, 10u, "55555555"));
    /* The domain's SCP03 key set and Milenage's key, wherever in their objects they stand; the ISD-R's key set on the platform. */
    CHECK(object_holds(&fs, URDOS_OBJECT_KEYSET_SCP03, SCP03_DEK, sizeof(SCP03_DEK)));
    CHECK(object_holds(&fs, URDOS_OBJECT_AKA, MILENAGE_K, sizeof(MILENAGE_K)));
    CHECK(object_holds(&platform.fs, URDOS_OBJECT_KEYSET_SCP03, RECORD_ISDR_ENC, sizeof(RECORD_ISDR_ENC)));
    if (fresh) {
        /* What the transactions below change, as the image was made: PIN 1 with one try used, EF.ACM's records, EF.LOCI, the SCP80 counter. */
        CHECK(pin_is(&fs, URDOS_SECRET_PIN, 0x01u, mf, 2u, 3u, "1234\xFF\xFF\xFF\xFF"));
        CHECK(record_is(&fs, usim, 0x6F39u, 1u, ACM_1, 3u));
        CHECK(record_is(&fs, usim, 0x6F39u, 3u, (const uint8_t *)"\x00\x00\x42", 3u));
        CHECK(file_is(&fs, usim, 0x6F7Eu, "FFFFFFFF00F1100000FF01"));
        CHECK(object_holds(&fs, URDOS_OBJECT_KEYSET, (const uint8_t *)"\x00\x00\x00\x01\x02", 5u));
        /* What the card's history left: EF.SMSP's record and the default SM-DP+ address of its last transaction. */
        CHECK(record_is(&fs, usim, 0x6F42u, 1u, SMSP_AFTER, sizeof(SMSP_AFTER)));
        CHECK(urdos_platform_get(&platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, have, sizeof(have), &len) && len == strlen(DP_ADDRESS) &&
              memcmp(have, DP_ADDRESS, len) == 0);
    }
    if (urdos_test_failures != before) {
        printf("  %s: an item the image was made with does not read back by value\n", what);
    }
}

/* ---- writes on the old image: the card's transactions ---- */

static urdos_node child_of_usim(uint16_t fid)
{
    return urdos_fs_child(&fs, usim_of(&fs), fid);
}

/* Transaction `k` of the run: a PIN's tries, a transparent EF, a cyclic record, the OTA counter, a platform item, a record. */
static bool card_txn(unsigned k)
{
    uint8_t data[28];
    unsigned round = k / TXN_KINDS;
    bool ok;
    unsigned i;

    if (!urdos_tx_begin(&platform.tx)) {
        return false;
    }
    switch (k % TXN_KINDS) {
    case 0u: {
        /* PIN 1 at the MF: a wrong presentation takes a try, a right one gives them back (TS 102 221 v18.4 clause 11.1.9). */
        urdos_pin pin = urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs));
        urdos_pin_info info;

        ok = pin != URDOS_PIN_NONE && urdos_fs_pin_info(&fs, pin, &info);
        if (ok) {
            info.tries_left = (uint8_t)((round % 2u == 0u) ? 1u : 3u);
            ok = urdos_fs_pin_update(&fs, pin, &info);
        }
        break;
    }
    case 1u:
        /* EF.LOCI (TS 31.102 clause 4.2.17): eleven octets, a location update. */
        for (i = 0u; i < 11u; i++) {
            data[i] = (uint8_t)(0x10u * round + i);
        }
        ok = urdos_fs_write(&fs, child_of_usim(0x6F7Eu), 0u, data, 11u);
        break;
    case 2u:
        /* EF.ACM, cyclic: a new record takes the oldest place. */
        data[0] = 0x00u;
        data[1] = 0x02u;
        data[2] = (uint8_t)round;
        ok = urdos_fs_cyclic_write(&fs, child_of_usim(0x6F39u), data);
        break;
    case 3u: {
        /* The SCP80 key set's replay counter, its first five octets (core/src/sd.c): counted up. */
        urdos_object set = urdos_fs_object_find_variant(&fs, URDOS_OBJECT_KEYSET, urdos_fs_mf(&fs), 0x01u);

        memcpy(data, "\x00\x00\x00\x01\x03", 5u);
        data[4] = (uint8_t)(data[4] + round);
        ok = set != URDOS_OBJECT_NONE && urdos_fs_object_write(&fs, set, 0u, data, 5u);
        break;
    }
    case 4u: {
        /* The default SM-DP+ address of the platform (SGP.22 v2.7 clause 5.7.4, SetDefaultDpAddress). */
        char address[32];
        int n = snprintf(address, sizeof(address), "dp%u.example.test", round);

        ok = n > 0 && urdos_platform_put(&platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, (const uint8_t *)address, (size_t)n) == URDOS_PLATFORM_OK;
        break;
    }
    default:
        /* EF.SMSP's record, 28 octets. */
        for (i = 0u; i < sizeof(data); i++) {
            data[i] = (uint8_t)(0xA0u + round + i);
        }
        ok = urdos_fs_write_record(&fs, child_of_usim(0x6F42u), 1u, data);
        break;
    }
    if (!ok) {
        urdos_tx_abort(&platform.tx);
        return false;
    }
    return urdos_tx_commit(&platform.tx);
}

/* The store's logical octets: what the card's state is, below every layer. */
static uint8_t states[TXN_MAX + 1u][STORE_MAX];
static uint8_t now[STORE_MAX];

static bool state_read(uint8_t *out)
{
    return urdos_store_read(&store, 0u, out, urdos_store_size(&store));
}

/* Which state of the run the store holds: its index, or -1 for none. Only `k` (before transaction k) and `k + 1` count. */
static int state_index(unsigned k)
{
    uint32_t size = urdos_store_size(&store);

    if (!state_read(now)) {
        return -1;
    }
    if (memcmp(now, states[k], size) == 0) {
        return (int)k;
    }
    if (memcmp(now, states[k + 1u], size) == 0) {
        return (int)k + 1;
    }
    return -1;
}

static unsigned long ops_end[TXN_MAX];

/* The transaction an operation of the run falls in. */
static unsigned txn_of(unsigned long op, unsigned count)
{
    unsigned k;

    for (k = 0u; k < count; k++) {
        if (op <= ops_end[k]) {
            return k;
        }
    }
    return count;
}

/* After a cut: a start that writes nothing and finds no forgery and no failure, with the state before or after. -1 if not. */
static int recover(const frozen_image *im, unsigned k, unsigned long cut, unsigned style)
{
    int found;

    flash_model_power_on(&flash);
    if (!card_open(im)) {
        printf("  %s: no start after a cut at operation %lu, style %u\n", im->what, cut, style);
        return -1;
    }
    if (flash.ops != 0u || store.version != FROZEN_VERSION || store.forged != 0u || urdos_store_alarm(&store) || urdos_store_failure(&store)) {
        printf("  %s: the start after a cut at operation %lu, style %u, wrote, is of version %u, or found a forgery or a failure\n", im->what, cut,
               style, (unsigned)store.version);
        return -1;
    }
    found = state_index(k);
    if (found < 0) {
        printf("  %s: after a cut at operation %lu, style %u, in transaction %u, the store holds neither its state before nor after\n", im->what,
               cut, style, k);
    }
    return found;
}

static void test_cuts(const frozen_image *im)
{
    unsigned count = im->rounds * TXN_KINDS;
    unsigned long total;
    unsigned long cut;
    unsigned long in_erase = 0u, in_cleaning = 0u, in_commit = 0u, in_data = 0u, kept = 0u, second_cuts = 0u;
    unsigned k;
    unsigned style;

    if (count > TXN_MAX) {
        CHECK(false);
        return;
    }
    /* Once without a cut: each transaction's last operation and the state after it. */
    memcpy(flash.bytes, frozen, flash.api.size);
    flash_model_power_on(&flash);
    CHECK(card_open(im));
    CHECK(state_read(states[0]));
    flash.ops = 0u;
    for (k = 0u; k < count; k++) {
        if (!card_txn(k)) {
            CHECK(false);
            printf("  %s: transaction %u of the run is refused on the old image\n", im->what, k);
            return;
        }
        ops_end[k] = flash.ops;
        CHECK(state_read(states[k + 1u]));
    }
    total = flash.ops;
    CHECK(!flash.violation);
    flash_model_power_on(&flash);
    CHECK(card_open(im) && state_index(count - 1u) == (int)count);
    check_kept(im->what, false);

    for (cut = 1u; cut <= total; cut++) {
        for (style = 0u; style < 3u; style++) {
            unsigned at;
            int found;
            unsigned long second;
            unsigned next;

            memcpy(flash.bytes, frozen, flash.api.size);
            flash_model_power_on(&flash);
            flash.rng = (uint32_t)(cut * 2654435761u + style) | 1u;
            if (!card_open(im)) {
                CHECK(false);
                return;
            }
            flash.ops = 0u;
            flash.cut_at = cut;
            flash.style = (cut_style)style;
            for (next = 0u; next < count && card_txn(next); next++) {
            }
            if (next >= count || !flash.dead) {
                CHECK(false);
                printf("  %s: the cut at operation %lu did not stop the run\n", im->what, cut);
                return;
            }
            at = txn_of(cut, count);
            CHECK_EQ_U(at, next);
            if (flash.cut_kind < 0) {
                in_erase++;
            } else if (flash.cut_kind == 0xA7) {
                in_cleaning++;
            } else if (flash.cut_kind == 0xC0) {
                in_commit++;
            } else {
                in_data++;
            }
            found = recover(im, at, cut, style);
            if (found < 0) {
                CHECK(false);
                return;
            }
            kept += (found == (int)at + 1);
            /* Written on; the power goes once more somewhere in that. */
            second = 1u + (cut * 7u + style * 13u) % 60u;
            flash.ops = 0u;
            flash.cut_at = second;
            flash.style = CUT_PART;
            for (next = (unsigned)found; next < count && card_txn(next); next++) {
            }
            if (next < count) {
                if (!flash.dead) {
                    CHECK(false);
                    printf("  %s: transaction %u refused after a cut at operation %lu, style %u\n", im->what, next, cut, style);
                    return;
                }
                second_cuts++;
                found = recover(im, next, cut, style + 10u);
                if (found < 0) {
                    CHECK(false);
                    return;
                }
                for (next = (unsigned)found; next < count && card_txn(next); next++) {
                }
                if (next < count) {
                    CHECK(false);
                    printf("  %s: transaction %u refused after two cuts (first at operation %lu, style %u)\n", im->what, next, cut, style);
                    return;
                }
            } else {
                flash.cut_at = 0u;
            }
            /* The run's end, and a start that holds it. */
            flash_model_power_on(&flash);
            if (!card_open(im) || state_index(count - 1u) != (int)count || store.forged != 0u || flash.violation) {
                CHECK(false);
                printf("  %s: the run's end is lost after a cut at operation %lu, style %u\n", im->what, cut, style);
                return;
            }
        }
    }
    check_kept(im->what, false);
    /* The cuts fell where it is hard: in erases, in cleaning, in commit pages, in a transaction's pages; a cut commit both ways. */
    CHECK(in_erase > 0u);
    CHECK(in_cleaning > 0u);
    CHECK(in_commit > 0u);
    CHECK(in_data > 0u);
    CHECK(kept > 0u && kept < in_commit);
    printf("store format 3, %s: %u card transactions written on the frozen image, %lu operations, a cut at each in 3 styles (%lu in an erase, "
           "%lu in cleaning, %lu in a commit page, %lu in a transaction's page; %lu commits kept), %lu second cuts\n",
           im->what, count, total, in_erase, in_cleaning, in_commit, in_data, kept, second_cuts);
}

/* ---- the test ---- */

static void test_image(const frozen_image *im, const char *folder, const char *sums)
{
    char path[1024];
    char name[256];
    size_t len = 0u;
    size_t list_len = 0u;
    size_t now_len = 0u;
    char *bytes;
    char *list;
    char *text;

    path_of(path, sizeof(path), folder, im->name, ".bin");
    bytes = read_file(path, &len);
    flash_for(im);
    CHECK(bytes != NULL && len == flash.api.size);
    if (bytes == NULL || len != flash.api.size) {
        printf("  %s: %s is missing or not %lu octets\n", im->what, path, (unsigned long)flash.api.size);
        free(bytes);
        return;
    }
    snprintf(name, sizeof(name), "%s.bin", im->name);
    CHECK(sum_holds(sums, name, bytes, len));
    memcpy(frozen, bytes, len);
    memcpy(flash.bytes, bytes, len);
    free(bytes);

    /* Mounted by this build: no write, version 3, its geometry's header and content, nothing forged, no failure. */
    flash_model_power_on(&flash);
    CHECK(card_open(im));
    CHECK_EQ_U(flash.ops, 0);
    CHECK_EQ_U(store.version, FROZEN_VERSION);
    CHECK_EQ_U(store.header, im->tagged ? 28u : 20u);
    CHECK_EQ_U(store.content, im->program_unit - (im->tagged ? 28u : 20u));
    CHECK_EQ_U(store.forged, 0);
    CHECK(!urdos_store_alarm(&store));
    CHECK(!urdos_store_failure(&store));
    CHECK_EQ_U(urdos_store_size(&store), PLATFORM_PAGES * im->unit);

    /* Every item as the listing of the image has it. */
    path_of(path, sizeof(path), folder, im->name, ".txt");
    list = read_file(path, &list_len);
    snprintf(name, sizeof(name), "%s.txt", im->name);
    CHECK(list != NULL && sum_holds(sums, name, list, list_len));
    text = listing_now(im, &now_len);
    CHECK(text != NULL && list != NULL && now_len == list_len && memcmp(text, list, list_len) == 0);
    if (text != NULL && list != NULL && (now_len != list_len || memcmp(text, list, list_len) != 0)) {
        size_t at = 0u;

        while (at < now_len && at < list_len && text[at] == list[at]) {
            at++;
        }
        while (at > 0u && list[at - 1u] != '\n') {
            at--;
        }
        printf("  %s: the card reads otherwise than its listing from octet %lu of it:\n  listed: %.160s\n  read:   %.160s\n", im->what,
               (unsigned long)at, &list[at], &text[at]);
    }
    free(text);
    free(list);
    check_kept(im->what, true);
    printf("store format 3, %s: the frozen image (%lu octets, %u logical pages %s) mounted without a write and read back whole\n", im->what,
           (unsigned long)flash.api.size, (unsigned)im->logical, im->tagged ? "ciphered and tagged" : "in clear");
    test_cuts(im);
}

static int test(const char *folder)
{
    char path[1024];
    size_t sums_len = 0u;
    size_t script_len = 0u;
    char *sums;
    char *script;
    unsigned i;

    /* The build's format: version 3, or a later one that declares its migration from version 3. */
    CHECK(MIGRATION_OR_SAME);
    if (!MIGRATION_OR_SAME) {
        printf("store format: this build makes version %u and declares no migration from version 3 (URDOS_STORE_MIGRATES_FROM_3): a "
               "firmware update would not keep the profiles on the cards in the field\n", (unsigned)URDOS_STORE_VERSION);
    }
    /* What urdos_store_format makes is the version the build says it makes. */
    flash_model_init(&flash, 6u * 4096u, 256u, 4096u);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, urdos_store_max_logical_pages(&flash.api)), URDOS_STORE_OK);
    CHECK_EQ_U(store.version, URDOS_STORE_VERSION);
    /*
     * The Pico 2 takes its store's logical pages from the flash at every start (ports/pico2/main.c, board_start:
     * urdos_store_max_logical_pages of its store, at most 6144), and they enter every page's identity byte (store_id)
     * and the platform's unit (the store's size over them). The images hold 48 or 2736; a later build that counted
     * otherwise on the board's store, or moved it, would find no page of the store format 3 wrote there. Held here at
     * what the release counts: 383 sectors of 4096 in pages of 256, 3039 logical pages of 236 octets in clear.
     */
    {
        const urdos_flash pico2 = { NULL, PICO2_STORE_SIZE, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, flash.api.read, NULL, NULL, NULL, NULL };

        CHECK_EQ_U(PICO2_STORE_SIZE, 383u * 4096u);
        CHECK_EQ_U(PICO2_FLASH_PAGE, 256u);
        CHECK_EQ_U(PICO2_FLASH_SECTOR, 4096u);
        CHECK_EQ_U(urdos_store_max_logical_pages(&pico2), PICO2_LOGICAL_V3);
    }

    snprintf(path, sizeof(path), "%s/sha256.txt", folder);
    sums = read_file(path, &sums_len);
    CHECK(sums != NULL);
    if (sums == NULL) {
        printf("store format 3: %s does not read\n", path);
        return 1;
    }
    snprintf(path, sizeof(path), "%s/card.prov", folder);
    script = read_file(path, &script_len);
    CHECK(script != NULL && sum_holds(sums, "card.prov", script, script_len));
    free(script);
    for (i = 0u; i < IMAGE_COUNT; i++) {
        test_image(&IMAGES[i], folder, sums);
    }
    free(sums);
    printf("%d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
    return urdos_test_failures == 0 ? 0 : 1;
}

/* ---- the images made (tools/store_v3_images.py) ---- */

static int make(const char *script, const char *folder)
{
    char path[1024];
    unsigned i;

    for (i = 0u; i < IMAGE_COUNT; i++) {
        const frozen_image *im = &IMAGES[i];
        size_t len = 0u;
        char *text;

        if (!card_make(im, script) || !card_history(im)) {
            return 1;
        }
        /* Started again from the flash alone, as the test starts it, and listed. */
        flash_model_power_on(&flash);
        if (!card_open(im) || flash.violation) {
            fprintf(stderr, "%s: the made image does not start\n", im->name);
            return 1;
        }
        text = listing_now(im, &len);
        path_of(path, sizeof(path), folder, im->name, ".bin");
        if (text == NULL || !write_file(path, flash.bytes, flash.api.size)) {
            fprintf(stderr, "%s: not written\n", path);
            free(text);
            return 1;
        }
        path_of(path, sizeof(path), folder, im->name, ".txt");
        if (!write_file(path, text, len)) {
            fprintf(stderr, "%s: not written\n", path);
            free(text);
            return 1;
        }
        free(text);
        fprintf(stderr, "%s: %lu octets, %lu pages programmed, %lu units erased\n", im->name, (unsigned long)flash.api.size, flash.programs,
                flash.erases);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--make") == 0) {
        return make(argv[2], argv[3]);
    }
    if (argc != 2) {
        fprintf(stderr, "usage: urdos-store-v3 <tests/data/store-v3>\n       urdos-store-v3 --make <card.prov> <folder>\n");
        return 2;
    }
    return test(argv[1]);
}
