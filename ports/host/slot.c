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

/* UrdOS on the workstation: the platform on a flash file's store (slot.h). */
#include "slot.h"

#include <string.h>

#include "urdos/ci_info.h"
#include "urdos/domain.h"
#include "urdos/ecasd.h"
#include "urdos/applet_rt.h"
#include "urdos/osupdate.h"
#include "urdos/privilege.h"
#include "urdos/rat.h"
#include "urdos/sd_isdr.h"

/*
 * The shape for a store of `pages` units and `slots` profile slots: the platform's room a quarter of the store, 16 units at least and the
 * design's 2,048 at most; two first units; a registry of `slots` profiles; 16 + 4 x slots files (48 for eight: the registry, the eUICC's
 * own items, and a slot's metadata, enterprise configuration, connectivity parameters and RPM record, URDOS_PLATFORM_FILE_METADATA and
 * its kin) and 48 objects (the eUICC's keys, the ISD-A's store and key records, the ISD-A's and the ISD-R's OTA counters, the SEMS
 * Application's records and what its scripts make). No reserve yet: its size is fixed when the records of the notifications exist.
 */
static urdos_platform_shape shape_for(uint16_t pages, uint16_t slots)
{
    urdos_platform_shape shape;
    uint32_t room = pages / 4u;

    room = (room < 16u) ? 16u : room;
    room = (room > HOST_PLATFORM_ROOM_MAX) ? HOST_PLATFORM_ROOM_MAX : room;
    shape.room = (uint16_t)room;
    shape.first = 2u;
    /* The registry, its tables, the items, and the files of the profiles' metadata and the notifications (9 more). */
    shape.nodes = (uint16_t)(16u + 4u * slots);
    /*
     * 16 for the eUICC's keys and what the ISD-A's domain puts on the platform's file system: its Data
     * Store (GPCS v2.4 clause 11.11, STORE DATA, which GPCS Table 11-1 requires of a domain with Authorized
     * Management), URDOS_SD_STORE_PARTS of the ISD's room, two objects, and two key records of the keys
     * that are no AES set's (urdos/sd.h, up to three objects each). With 8 a STORE DATA left no object for
     * a key set PUT KEY makes with no profile ('6A 84', tests/test_isd_a.py). 18 with the ISD-A's and the
     * ISD-R's OTA counters, an object each on the platform (core/src/ota_counter.c urdos_ota_counters_make;
     * TS 102 225 v19 Annex A.1), the margin kept. 48 in all, budget.json "platform": those 18; the SEMS
     * Application's 9 (its record and status, the three certificates of Table 7-36 in two parts each, the
     * PERSO record: core/src/sems.c); 21 for what scripts make (an owner record for each object a script
     * creates, GP Amendment I v1.2 clause 4.9, and the triple DES key sets of SEMS_PULL_KEY_GP and
     * SEMS_STORE_KEY, three objects each). 30 more entries of 16 octets: 480 octets of the platform's file
     * system in its room, no RAM (urdos_fs keeps only the count, the capacity and where the table starts).
     */
    shape.objects = 48u;
    shape.slots = slots;
    shape.reserve = 0u;
    return shape;
}

static urdos_platform_memory memory_of(host_slot *slot)
{
    urdos_platform_memory memory;

    memory.table = slot->platform_table;
    memory.table_entries = HOST_PLATFORM_ROOM_MAX;
    memory.bitmap = slot->bitmap;
    memory.bitmap_octets = (uint16_t)sizeof(slot->bitmap);
    return memory;
}

/* The default file system in the platform's last slot; closed again: the image tool does not need it open. */
static bool default_file_system(host_slot *slot, const urdos_platform_shape *shape)
{
    bool ok = urdos_tx_begin(&slot->platform.tx) &&
              urdos_platform_default_create(&slot->platform, (uint16_t)(shape->slots - 1u), &slot->fallback, slot->fallback_table,
                                            (uint16_t)(sizeof(slot->fallback_table) / sizeof(slot->fallback_table[0])),
                                            &slot->fallback_fs) == URDOS_PLATFORM_OK &&
              urdos_tx_commit(&slot->platform.tx);

    urdos_platform_profile_close(&slot->fallback);
    return ok;
}

const urdos_storage *host_slot_create(host_slot *slot, host_flash *flash, uint16_t slots)
{
    const urdos_storage *below = urdos_store_storage(&flash->store);
    urdos_platform_memory memory = memory_of(slot);
    urdos_platform_shape shape = shape_for(flash->logical_pages, slots);
    uint32_t unit = below->size / flash->logical_pages;
    uint16_t boot = urdos_platform_boot_units(unit, shape.room);
    uint16_t room;

    memset(&slot->profile, 0, sizeof(slot->profile));
    if (slots < 2u || slots > HOST_PLATFORM_SLOTS_MAX) {
        fprintf(stderr, "a platform has 2 to %u profile slots, not %u\n", (unsigned)HOST_PLATFORM_SLOTS_MAX, (unsigned)slots);
        return NULL;
    }
    if (boot == 0u || (uint32_t)boot + shape.first + 8u > flash->logical_pages) {
        fprintf(stderr, "this flash is too small for the platform: %u pages of %lu octets\n", flash->logical_pages, (unsigned long)unit);
        return NULL;
    }
    /* The profile's file system can be as large as what the platform leaves: it is never promised more than there is. */
    room = (uint16_t)(flash->logical_pages - boot - shape.first);
    if (urdos_platform_format(&slot->platform, below, unit, &shape, &memory) != URDOS_PLATFORM_OK || !default_file_system(slot, &shape) ||
        !urdos_tx_begin(&slot->platform.tx) || urdos_platform_profile_create(&slot->platform, 0u, room) != URDOS_PLATFORM_OK ||
        !urdos_tx_commit(&slot->platform.tx) ||
        urdos_platform_profile_open(&slot->platform, 0u, &slot->profile, slot->profile_table, HOST_FLASH_LOGICAL_MAX) != URDOS_PLATFORM_OK) {
        fprintf(stderr, "the store did not take the platform: this flash is too small, or its pages are (%u pages of %lu octets)\n",
                flash->logical_pages, (unsigned long)unit);
        return NULL;
    }
    return &slot->profile.slice.storage;
}

int host_slot_enable(host_slot *slot, const urdos_fs *fs)
{
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    urdos_node file = urdos_fs_child(fs, urdos_fs_mf(fs), 0x2FE2u);

    /* EF.ICCID '2FE2' under the MF (TS 102 221 v18.4 clause 13.2): ten octets. A profile without one is listed by its AID alone. */
    if (!urdos_tx_begin(&slot->platform.tx)) {
        return -1;
    }
    if (file != URDOS_NODE_NONE && urdos_fs_read(fs, file, 0u, iccid, sizeof(iccid)) &&
        urdos_platform_profile_describe(&slot->platform, 0u, iccid, 2u, 0u) != URDOS_PLATFORM_OK) {
        urdos_tx_abort(&slot->platform.tx);
        return -1;
    }
    /* A profile of the image is made with the card. */
    if (urdos_platform_profile_preinstalled(&slot->platform, 0u) != URDOS_PLATFORM_OK) {
        urdos_tx_abort(&slot->platform.tx);
        return -1;
    }
    if (urdos_platform_profile_set_state(&slot->platform, 0u, URDOS_PROFILE_ENABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&slot->platform.tx)) {
        return -1;
    }
    return 0;
}

int host_slot_open(host_slot *slot, host_flash *flash)
{
    const urdos_storage *below = urdos_store_storage(&flash->store);
    urdos_platform_memory memory = memory_of(slot);

    memset(&slot->profile, 0, sizeof(slot->profile));
    return (urdos_platform_mount(&slot->platform, below, below->size / flash->logical_pages, &memory) == URDOS_PLATFORM_OK) ? 0 : -1;
}

/* A file of the identity folder, whole; 0 for one that is not there, -1 for one that is too long or does not read. */
static long identity_file(const char *folder, const char *name, uint8_t *out, size_t cap)
{
    char path[1024];
    FILE *file;
    size_t got;
    int more;

    if (snprintf(path, sizeof(path), "%s/%s", folder, name) >= (int)sizeof(path)) {
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    got = fread(out, 1, cap, file);
    more = fgetc(file);
    (void)fclose(file);
    return (more == EOF) ? (long)got : -1;
}

/*
 * The RAT a card is made with when its identity has no file `rat`: SGP.33-1 v1.2 Annex G.1.4's, "Only one
 * PPAR authorizing PPR1 and PPR2 for all MNOs with End User consent required" (#PPRS_ALLOWED, SGP.23 v1.14
 * Annex D.3.2), as pySim's module encodes it (tests/test_rat_default.py holds the two to one another). An
 * empty file `rat` is a table with no rule, every PPR forbidden (SGP.22 v2.7 clause 2.9.2.1).
 */
static const uint8_t DEFAULT_RAT[] = { 0x30, 0x15, 0x80, 0x02, 0x05, 0x60, 0xA1, 0x0B, 0x30, 0x09, 0x80, 0x03,
                                       0xEE, 0xEE, 0xEE, 0x81, 0x00, 0x82, 0x00, 0x82, 0x02, 0x07, 0x80 };

static bool identity_has(const char *folder, const char *name)
{
    char path[1024];
    FILE *file;

    if (snprintf(path, sizeof(path), "%s/%s", folder, name) >= (int)sizeof(path)) {
        return false;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return false;
    }
    (void)fclose(file);
    return true;
}

/*
 * The ISD-A of an identity: index 0 on the platform's file system in the layouts of urdos/sd.h, outside every
 * profile. `isd_a_keys`: keys '01' to '03' of its SCP03 key set, key version '30', AES of 16 octets each (48
 * octets; CIC v2.1 clause 5.7.2.1: "Key Identifiers 1, 2 and 3"). `isd_a_aid`: its AID, 5 to 16 octets; without the file the
 * default, an unregistered proprietary AID (ISO/IEC 7816-5 category 'F': no RID is used). Privileges
 * URDOS_PRIV_ISD_A, '80 C0 00' (urdos/privilege.h: Security Domain, Trusted Path, Authorized Management; held to what
 * a domain of its kind may hold), life cycle PERSONALIZED, associated with itself. Its AID is none of the eUICC's own
 * (urdos_domain_aid_reserved: the ISD-R's, the ECASD's, an ISD-P's), which SELECT would reach first or not at all.
 */
static const uint8_t ISD_A_DEFAULT_AID[] = { 0xF0, 0x55, 0x72, 0x64, 0x4F, 0x53, 0x49, 0x53, 0x44, 0x41 };
/* The ISD-A's heap in units (61,440 octets on a 240-octet unit). */
#define ISD_A_HEAP_ROOM 256u
#define ISD_A_KEY_VERSION 0x30u
#define ISD_A_KEY_LEN 16u

static bool isd_a_make(host_slot *slot, const char *folder, uint8_t *octets, size_t cap)
{
    urdos_sd sd;
    urdos_sd_key key;
    long len;
    uint8_t id;
    bool ok = true;

    memset(&sd, 0, sizeof(sd));
    len = identity_has(folder, "isd_a_aid") ? identity_file(folder, "isd_a_aid", octets, cap) : (long)sizeof(ISD_A_DEFAULT_AID);
    if (!identity_has(folder, "isd_a_aid")) {
        memcpy(octets, ISD_A_DEFAULT_AID, sizeof(ISD_A_DEFAULT_AID));
    }
    if (len < 5 || len > (long)URDOS_SD_AID_MAX || urdos_domain_aid_reserved(octets, (uint8_t)len)) {
        fprintf(stderr, "the identity's isd_a_aid is no AID of 5 to 16 octets, or one of the eUICC's own\n");
        return false;
    }
    sd.aid_len = (uint8_t)len;
    memcpy(sd.aid, octets, (size_t)len);
    {
        static const uint8_t privileges[URDOS_PRIVILEGES_LEN] = URDOS_PRIV_ISD_A;

        memcpy(sd.privileges, privileges, sizeof(privileges));
        /* urdos-build: `isd_a_privileges`, three octets, in place of the default. */
        if (identity_has(folder, "isd_a_privileges") &&
            identity_file(folder, "isd_a_privileges", sd.privileges, sizeof(sd.privileges)) != (long)URDOS_PRIVILEGES_LEN) {
            fprintf(stderr, "the identity's isd_a_privileges is not three octets\n");
            return false;
        }
        if (urdos_privileges_check(URDOS_PRIV_KIND_ISD_A, sd.privileges, NULL) != URDOS_PRIV_OK) {
            fprintf(stderr, "the ISD-A's privileges are not those a domain of its kind may hold\n");
            return false;
        }
    }
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    /* `isd_a_lcs`, SELECTABLE '07' or PERSONALIZED '0F' (GPCS v2.3.1 Table 11-5), in place of PERSONALIZED. */
    if (identity_has(folder, "isd_a_lcs") &&
        (identity_file(folder, "isd_a_lcs", &sd.life_cycle, 1u) != 1L || (sd.life_cycle != 0x07u && sd.life_cycle != URDOS_SD_PERSONALIZED))) {
        fprintf(stderr, "the identity's isd_a_lcs is not SELECTABLE '07' or PERSONALIZED '0F'\n");
        return false;
    }
    sd.associated = 0u;
    if (urdos_sd_create(&slot->platform.fs, 0u, &sd) != URDOS_FS_OK) {
        fprintf(stderr, "the ISD-A does not go into the platform's file system\n");
        return false;
    }
    /* Without `isd_a_keys` the ISD-A's key sets are the script's key lines of owner=isda (ports/host/provision.c). */
    len = identity_has(folder, "isd_a_keys") ? identity_file(folder, "isd_a_keys", octets, cap) : 0L;
    if (len != 0L && len != (long)(3u * ISD_A_KEY_LEN)) {
        fprintf(stderr, "the identity's isd_a_keys is no three AES keys of %u octets\n", ISD_A_KEY_LEN);
        return false;
    }
    for (id = 1u; ok && len != 0L && id <= 3u; id++) {
        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = ISD_A_KEY_LEN;
        memcpy(key.data, &octets[(id - 1u) * ISD_A_KEY_LEN], ISD_A_KEY_LEN);
        ok = urdos_sd_key_put(&slot->platform.fs, 0u, ISD_A_KEY_VERSION, id, &key, NULL) == URDOS_FS_OK;
    }
    memset(&key, 0, sizeof(key));
    if (!ok) {
        fprintf(stderr, "the ISD-A's key set does not go into the platform's file system\n");
        return false;
    }
    /*
     * Its two areas with its key set, in the same transaction: a heap of 256 units and a package area of
     * URDOS_LOAD_FILE_AREA_ROOM, so that a card with an ISD-A counts their tables in its free memory from the
     * start and a load into the ISD-A never fails on making them. A card without the key set has neither.
     */
    if (urdos_platform_area_create(&slot->platform, URDOS_AREA_ISDA, URDOS_AREA_HEAP, ISD_A_HEAP_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_area_create(&slot->platform, URDOS_AREA_ISDA, URDOS_AREA_PACKAGE, URDOS_LOAD_FILE_AREA_ROOM) != URDOS_PLATFORM_OK) {
        fprintf(stderr, "the ISD-A's heap and package area do not go into the platform\n");
        return false;
    }
    /* The ISD-A as made, for a factory reset to make it again (urdos/osupdate.h). */
    if (!urdos_osu_isda_keep(&slot->platform, ISD_A_HEAP_ROOM, URDOS_LOAD_FILE_AREA_ROOM)) {
        fprintf(stderr, "the ISD-A as made does not go into the platform's item FACTORY_ISDA\n");
        return false;
    }
    return true;
}

int host_slot_identity(host_slot *slot, const char *folder)
{
    static const struct {
        const char *name;
        urdos_platform_item item;
    } items[] = { { "eid", URDOS_PLATFORM_EID },
                  { "cert_euicc_nist.der", URDOS_PLATFORM_CERT_EUICC_NIST },
                  { "cert_euicc_brp.der", URDOS_PLATFORM_CERT_EUICC_BRP },
                  { "cert_eum_nist.der", URDOS_PLATFORM_CERT_EUM_NIST },
                  { "cert_eum_brp.der", URDOS_PLATFORM_CERT_EUM_BRP },
                  { "ci_keys", URDOS_PLATFORM_CI_KEYS },
                  { "default_dp_address", URDOS_PLATFORM_DEFAULT_DP_ADDRESS },
                  { "root_ds_address", URDOS_PLATFORM_ROOT_DS_ADDRESS },
                  { "rat", URDOS_PLATFORM_RAT },
                  { "sas", URDOS_PLATFORM_SAS_NUMBER },
                  /* The count of detected faults at which the card terminates, two octets big-endian. */
                  { "fault_limit", URDOS_PLATFORM_FAULT_LIMIT },
                  /* A107: the CRLs of the eIM's TLS CA, DER CertificateLists one after another (urdos/tls_policy.h). */
                  { "eim_tls_crl.der", URDOS_PLATFORM_EIM_TLS_CRL },
                  /* The IPAe's listening port, two octets big-endian. */
                  { "eim_inject_port", URDOS_PLATFORM_EIM_INJECT_PORT },
                  /*
                   * The default SM-DP+ address the card is made with is also the one a memory reset puts back
                   * (SGP.22 v2.7 clause 5.7.19, core/src/isdr.c); the lower time reference "SHALL be set during
                   * production" (SGP.22 v3.1 clause 4.6.3.1); the Key-DEK policy is made with the image.
                   */
                  { "default_dp_address", URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL },
                  { "lower_time_reference", URDOS_PLATFORM_RSP_LTR },
                  { "key_dek_policy", URDOS_PLATFORM_KEY_DEK_POLICY },
                  /* A321, A344: what the card keeps of each CI key beside it, one record per ci_keys record (urdos/ci_info.h). */
                  { "ci_info", URDOS_PLATFORM_CI_INFO },
                  /* The HPSIM's poll interval, seconds in four octets big-endian. */
                  { "hpsim_poll_interval", URDOS_PLATFORM_HPSIM_POLL_INTERVAL } };
    static const struct {
        const char *name;
        uint8_t curve;
    } keys[] = { { "sk_euicc_nist", 1u }, { "sk_euicc_brp", 2u } };
    static uint8_t octets[1024];
    long lengths[sizeof(items) / sizeof(items[0])];
    unsigned written = 0u;
    size_t i;
    bool ok = urdos_tx_begin(&slot->platform.tx);

    for (i = 0u; ok && i < sizeof(items) / sizeof(items[0]); i++) {
        long len = identity_file(folder, items[i].name, octets, sizeof(octets));

        if (items[i].item == URDOS_PLATFORM_RAT && !identity_has(folder, items[i].name)) {
            memcpy(octets, DEFAULT_RAT, sizeof(DEFAULT_RAT));
            len = (long)sizeof(DEFAULT_RAT);
        }
        lengths[i] = len;
        /* A RAT the card would not read is not written: the card takes such a table as one that allows nothing. */
        if (len > 0 && items[i].item == URDOS_PLATFORM_RAT && !urdos_rat_valid(octets, (size_t)len)) {
            fprintf(stderr, "the identity's rat is no Rules Authorisation Table the card reads (urdos/rat.h)\n");
            ok = false;
            break;
        }
        /* An SAS accreditation number the card would answer empty is not written (UTF8String (SIZE(0..64))). */
        if (len > 0 && items[i].item == URDOS_PLATFORM_SAS_NUMBER) {
            size_t characters = 0u;

            if (!urdos_utf8(octets, (size_t)len, &characters) || characters > 64u) {
                fprintf(stderr, "the identity's sas is no UTF-8 text of at most 64 characters\n");
                ok = false;
                break;
            }
        }
        /* A limit of another length would read as the default (urdos_applet_rt_fault_limit): refused rather than kept unread. */
        if (len > 0 && items[i].item == URDOS_PLATFORM_FAULT_LIMIT && len != 2) {
            fprintf(stderr, "the identity's fault_limit is not two octets\n");
            ok = false;
            break;
        }
        if (len < 0 || (len > 0 && urdos_platform_put(&slot->platform, items[i].item, octets, (size_t)len) != URDOS_PLATFORM_OK)) {
            fprintf(stderr, "the identity's %s does not go into the platform\n", items[i].name);
            ok = false;
        }
        written += (len > 0) ? 1u : 0u;
    }
    /*
     * A349: an eUICC's identity (its certificates) names the Root SM-DS: SGP.22 v2.7 clause 2.4.9, the ISD-R SHALL
     * "Provide the address of the Root SM-DS"; v3.1 clause 5.7.3, "A removable eUICC SHALL have at least one Root
     * SM-DS address configured". An identity of an EID and an ISD-A alone (no eUICC certificate) is no eUICC's.
     */
    if (ok && (lengths[1] > 0 || lengths[2] > 0) && lengths[7] <= 0) {
        fprintf(stderr, "the identity has eUICC certificates and no root_ds_address: an eUICC is made with its Root SM-DS address\n");
        ok = false;
    }
    /*
     * CI_INFO with one record per CI key, in their order (the card reads one
     * that is not so as none, so it is refused rather than kept unread).
     */
    /* Found by its item, not as the list's last (an item appended after it turned this check off). */
    size_t ci_info = 0u;

    while (ci_info < sizeof(items) / sizeof(items[0]) && items[ci_info].item != URDOS_PLATFORM_CI_INFO) {
        ci_info++;
    }
    if (ok && ci_info < sizeof(items) / sizeof(items[0]) && lengths[ci_info] > 0) {
        uint8_t scratch[URDOS_CI_INFO_MOST];
        long ci_len = lengths[5];

        if (ci_len < 0 || ci_len % (long)URDOS_PLATFORM_CI_RECORD != 0 ||
            !urdos_ci_info_read(&slot->platform, (size_t)ci_len / URDOS_PLATFORM_CI_RECORD, scratch)) {
            fprintf(stderr, "the identity's ci_info is not format %u with one record of %u octets per CI key of ci_keys\n", URDOS_CI_INFO_FORMAT,
                    URDOS_CI_INFO_RECORD);
            ok = false;
        }
    }
    /* A curve's EUM and eUICC certificates fit the room the card reads them into (URDOS_ISDR_CERTIFICATES_MAX: AuthenticateServer, GetCerts). */
    if (ok && (lengths[1] + lengths[3] > (long)URDOS_ISDR_CERTIFICATES_MAX || lengths[2] + lengths[4] > (long)URDOS_ISDR_CERTIFICATES_MAX)) {
        fprintf(stderr, "a curve's EUM and eUICC certificates are more than %u octets together, which the card reads them into\n",
                URDOS_ISDR_CERTIFICATES_MAX);
        ok = false;
    }
    for (i = 0u; ok && i < sizeof(keys) / sizeof(keys[0]); i++) {
        long len = identity_file(folder, keys[i].name, octets, sizeof(octets));

        if (len != 0 && (len != (long)URDOS_PLATFORM_KEY_LEN || urdos_platform_key_put(&slot->platform, keys[i].curve, octets) != URDOS_PLATFORM_OK)) {
            fprintf(stderr, "the identity's %s is no key of %u octets, or does not go into the platform\n", keys[i].name, URDOS_PLATFORM_KEY_LEN);
            ok = false;
        }
        written += (len > 0) ? 1u : 0u;
    }
    /* The ISD-A: made when the identity gives its key set or its AID, not made without. */
    if (ok && (identity_has(folder, "isd_a_keys") || identity_has(folder, "isd_a_aid"))) {
        ok = isd_a_make(slot, folder, octets, sizeof(octets));
    }
    /*
     * A322: the ECASD's EUM key set for key and certificate renewal (urdos/ecasd.h), `ecasd_keys`: the item ECASD_KEYS
     * as it is (format '01', key version '30' to '3F', key length 16, 24 or 32, Key-ENC, Key-MAC, Key-DEK). An
     * identity without it makes the card of before: the ECASD answers SELECT and GET DATA and has no key set.
     */
    if (ok && identity_has(folder, "ecasd_keys")) {
        long len = identity_file(folder, "ecasd_keys", octets, sizeof(octets));

        if (len <= 0 || !urdos_ecasd_make(&slot->platform, octets, (size_t)len)) {
            fprintf(stderr, "the identity's ecasd_keys is no EUM key set (format 1, a key version '30' to '3F', three AES keys of 16, "
                            "24 or 32 octets), or the ECASD does not go into the platform's file system\n");
            ok = false;
        }
    }
    /* A key read from a file lay in this buffer. */
    memset(octets, 0, sizeof(octets));
    if (ok && written == 0u) {
        fprintf(stderr, "%s holds nothing of an identity\n", folder);
        ok = false;
    }
    if (!ok) {
        urdos_tx_abort(&slot->platform.tx);
        return -1;
    }
    return urdos_tx_commit(&slot->platform.tx) ? 0 : -1;
}

/*
 * The ISD-R's record, made only for a script's ISD-R key lines: an image without them has none and is
 * the image of before. The record is core/src/sd_isdr.c's (its AID, privileges, life cycle fixed).
 */
int host_slot_isdr(urdos_platform *platform, uint8_t *index)
{
    if (platform == NULL || urdos_sd_isdr_make(&platform->fs, index) != URDOS_FS_OK) {
        fprintf(stderr, "the ISD-R's record does not go into the platform's file system\n");
        return -1;
    }
    return 0;
}
