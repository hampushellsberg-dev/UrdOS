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
 * UrdOS: Remote Profile Management (urdos/rpm.h; SGP.22 v3.1 clauses 2.10, 3.7.3 and 5.7.25).
 *
 * The request's octets are needed to the end (smdpSignature3 goes into the result's signature, each command is read in
 * its turn), and the card's other functions take the request buffer for scratch (the notifications of a deletion, the
 * metadata a listing reads): the RPM Package is copied into the results buffer first, the signature's object kept on
 * the stack, and the RpmCommandResults are laid one after the other in the work buffer as each command ends.
 */
#include <string.h>

#include "internal.h"
#include "psmo.h"
#include "sd_metadata.h"
#include "urdos/es10_profile.h"
#include "urdos/es10_rsp.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/rpm.h"
#include "urdos/wipe.h"

#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONTEXT_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
#define APPLICATION(n) URDOS_DER_TAG(0x40u, (n))
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER)
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OBJECT_IDENTIFIER)
#define TAG_UTF8 URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 12u)
/* Iccid ::= [APPLICATION 26] OCTET STRING (SIZE(10)); tagList [APPLICATION 28]; smdpSignature3 [APPLICATION 55]. */
#define TAG_ICCID APPLICATION(26u)
#define TAG_TAG_LIST APPLICATION(28u)
#define TAG_SIGNATURE APPLICATION(55u)
#define ICCID_LEN 10u
#define SIGNATURE_OBJECT (3u + URDOS_RSP_SIGNATURE_LEN)

/* The commands' rows (urdos/rpm.h): the RpmType bit and the result's tag of each. */
static const struct {
    uint8_t tag;
    uint8_t bit;
    uint8_t result;
} COMMAND[] = {
#define COMMAND_ROW(name, tag, bit, result) { (uint8_t)(tag), (uint8_t)(bit), (uint8_t)(result) },
    URDOS_RPM_COMMANDS(COMMAND_ROW)
#undef COMMAND_ROW
};

bool urdos_rpm_supported(void)
{
    return true;
}

/* ---- the RpmConfiguration (clause 2.4a.1.3) ---- */

/* One SEQUENCE's members in order: each optional one taken when it is next. */
typedef struct {
    const uint8_t *data;
    size_t len;
    size_t at;
    urdos_der_item next;
    bool has_next;
    bool bad;
} reader;

static void reader_begin(reader *r, const uint8_t *data, size_t len)
{
    r->data = data;
    r->len = len;
    r->at = 0u;
    r->bad = false;
    r->has_next = false;
    if (len > 0u) {
        urdos_der_in_status s = urdos_der_in_next(data, len, &r->at, &r->next);

        r->has_next = s == URDOS_DER_IN_ITEM;
        r->bad = !r->has_next;
    }
}

static bool reader_take(reader *r, urdos_der_tag tag, urdos_der_item *item)
{
    if (r->bad || !r->has_next || r->next.tag != tag) {
        return false;
    }
    *item = r->next;
    r->has_next = false;
    if (r->at < r->len) {
        r->has_next = urdos_der_in_next(r->data, r->len, &r->at, &r->next) == URDOS_DER_IN_ITEM;
        r->bad = !r->has_next;
    }
    return true;
}

/* Everything taken and nothing left. */
static bool reader_done(const reader *r)
{
    return !r->bad && !r->has_next;
}

/* The bit of a BIT STRING's content (RpmType): bit n of the named bits, the top bit of the first octet bit 0. */
static bool bit_set(const urdos_der_item *bits, unsigned bit)
{
    return bits->length >= 1u + bit / 8u + 1u && bits->value[0] <= 7u && (bits->value[1u + bit / 8u] & (0x80u >> (bit % 8u))) != 0u;
}

bool urdos_rpm_configuration_valid(const uint8_t *der, size_t len)
{
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_item list;
    reader top;
    reader entries;
    unsigned count = 0u;

    if (der == NULL || len == 0u || len > URDOS_RPM_CONFIGURATION_MAX || urdos_der_in_whole(der, len, TAG_SEQUENCE, &whole) != URDOS_DER_FITS) {
        return false;
    }
    reader_begin(&top, whole.value, whole.length);
    if (!reader_take(&top, CONTEXT_C(0u), &list)) {
        return false;
    }
    reader_begin(&entries, list.value, list.length);
    while (entries.has_next) {
        urdos_der_item entry;
        reader e;

        if (!reader_take(&entries, TAG_SEQUENCE, &entry)) {
            return false;
        }
        reader_begin(&e, entry.value, entry.length);
        if (!reader_take(&e, CONTEXT(0u), &item) || item.length == 0u) {
            return false;
        }
        if (reader_take(&e, CONTEXT(1u), &item) && (item.length == 0u || item.value[0] > 7u)) {
            return false;
        }
        (void)reader_take(&e, TAG_TAG_LIST, &item);
        if (!reader_done(&e)) {
            return false;
        }
        count++;
    }
    if (entries.bad || count == 0u) {
        return false;
    }
    (void)reader_take(&top, CONTEXT(1u), &item);
    (void)reader_take(&top, CONTEXT(2u), &item);
    return reader_take(&top, CONTEXT(3u), &item) && item.length > 0u && reader_done(&top);
}

urdos_platform_error urdos_rpm_configuration_store(urdos_platform *platform, uint16_t slot, const uint8_t *der, size_t len)
{
    urdos_profile_about about;
    urdos_platform_error error;

    if (platform == NULL || slot >= platform->shape.slots || (len > 0u && !urdos_rpm_configuration_valid(der, len))) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !urdos_platform_profile_about(platform, slot, &about)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    error = urdos_platform_file_resize(platform, URDOS_RPM_FILE(slot), (uint32_t)len);
    if (error == URDOS_PLATFORM_OK && len > 0u) {
        error = urdos_platform_file_write(platform, URDOS_RPM_FILE(slot), 0u, der, len);
    }
    return error;
}

bool urdos_rpm_configuration_load(const urdos_platform *platform, uint16_t slot, uint8_t *out, size_t cap, size_t *len)
{
    uint32_t size = 0u;

    *len = 0u;
    if (platform == NULL || slot >= platform->shape.slots || !urdos_platform_file_size(platform, URDOS_RPM_FILE(slot), &size) || size == 0u ||
        size > cap || !urdos_platform_file_read(platform, URDOS_RPM_FILE(slot), 0u, out, size) || !urdos_rpm_configuration_valid(out, size)) {
        return false;
    }
    *len = size;
    return true;
}

/* The length of the BER tag at `p` (ISO/IEC 8825-1 clause 8.1.2): one octet, or more while b8 is set after '1F'. */
static size_t tag_length(const uint8_t *p, size_t len)
{
    size_t n = 1u;

    if (len == 0u) {
        return 0u;
    }
    if ((p[0] & 0x1Fu) == 0x1Fu) {
        while (n < len && (p[n] & 0x80u) != 0u) {
            n++;
        }
        n++;
    }
    return (n <= len) ? n : 0u;
}

/* Whether a tag list (tags one after the other, clause 5.7.15) holds this tag. */
static bool listed(const uint8_t *list, size_t list_len, const uint8_t *tag, size_t len)
{
    size_t at = 0u;

    while (at < list_len) {
        size_t n = tag_length(&list[at], list_len - at);

        if (n == 0u) {
            return false;
        }
        if (n == len && memcmp(&list[at], tag, len) == 0) {
            return true;
        }
        at += n;
    }
    return false;
}

bool urdos_rpm_authorised(const uint8_t *config, size_t config_len, const uint8_t *oid, size_t oid_len, const uint8_t *ci_skid, size_t ci_skid_len,
                          urdos_rpm_command command, const uint8_t *update_tags, size_t update_tags_len)
{
    urdos_der_item whole;
    urdos_der_item list;
    urdos_der_item item;
    reader top;
    reader entries;
    unsigned bit = URDOS_RPM_BY_TAG_LIST;
    unsigned i;
    bool found = false;

    memset(&list, 0, sizeof(list));
    memset(&item, 0, sizeof(item));
    for (i = 0u; i < sizeof(COMMAND) / sizeof(COMMAND[0]); i++) {
        if (COMMAND[i].tag == (uint8_t)command) {
            bit = COMMAND[i].bit;
        }
    }
    if (oid == NULL || oid_len == 0u || !urdos_rpm_configuration_valid(config, config_len) ||
        urdos_der_in_whole(config, config_len, TAG_SEQUENCE, &whole) != URDOS_DER_FITS) {
        return false;
    }
    reader_begin(&top, whole.value, whole.length);
    (void)reader_take(&top, CONTEXT_C(0u), &list);
    reader_begin(&entries, list.value, list.length);
    while (!found && entries.has_next) {
        urdos_der_item entry;
        urdos_der_item rpm_type;
        urdos_der_item tags;
        bool has_type;
        bool has_tags;
        reader e;

        memset(&entry, 0, sizeof(entry));
        memset(&tags, 0, sizeof(tags));
        memset(&rpm_type, 0, sizeof(rpm_type));
        (void)reader_take(&entries, TAG_SEQUENCE, &entry);
        reader_begin(&e, entry.value, entry.length);
        (void)reader_take(&e, CONTEXT(0u), &item);
        has_type = reader_take(&e, CONTEXT(1u), &rpm_type);
        has_tags = reader_take(&e, TAG_TAG_LIST, &tags);
        if (item.length != oid_len || memcmp(item.value, oid, oid_len) != 0) {
            continue;
        }
        found = true;
        if (bit != URDOS_RPM_BY_TAG_LIST) {
            /* "a bit set to '1' indicates that the Managing SM-DP+ is allowed to perform the corresponding RPM Command". */
            if (!has_type || !bit_set(&rpm_type, bit)) {
                return false;
            }
        } else {
            /* "the list of data objects that the Managing SM-DP+ can update SHALL be specified in the tagList". */
            size_t at = 0u;

            if (!has_tags || update_tags_len == 0u) {
                return false;
            }
            while (at < update_tags_len) {
                size_t n = tag_length(&update_tags[at], update_tags_len - at);

                if (n == 0u || !listed(tags.value, tags.length, &update_tags[at], n)) {
                    return false;
                }
                at += n;
            }
        }
    }
    if (!found) {
        return false;
    }
    /* "allowedCiPKId specifies the only eSIM CA RootCA public key that is allowed for authentication of the Managing SM-DP+(s)". */
    (void)reader_take(&top, CONTEXT(1u), &item);
    if (reader_take(&top, CONTEXT(2u), &item)) {
        return ci_skid != NULL && item.length == ci_skid_len && memcmp(item.value, ci_skid, ci_skid_len) == 0;
    }
    return true;
}

/* ---- LoadRpmPackage (clause 5.7.25) ---- */

/* What the package's run keeps while its commands go: the marks it makes, which commands came, where the results stand. */
typedef struct {
    uint16_t off;      /* "to be disabled": the enabled profile a Disable marked, or URDOS_SLOT_NONE */
    uint16_t on;       /* "to be enabled" */
    bool disabled;     /* a Disable came */
    bool enabled;      /* an Enable came */
    bool contact;      /* a Contact PCMP came: nothing may follow it */
    uint8_t ci_skid[20];
    size_t ci_skid_len;
    size_t used;       /* octets of RpmCommandResults in the work buffer */
} run_state;

/* The work buffer's room for the results: what the response holds beside them (heads, metadata, OID, signature). */
#define RESULTS_ROOM (URDOS_ISDR_RESPONSE_MAX - 448u)

static uint16_t profile_of(const urdos_card *card, const uint8_t *iccid, size_t len, urdos_profile_about *about)
{
    uint16_t slot;

    for (slot = 0u; len == ICCID_LEN && slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, about) && about->described &&
            (about->state == (uint8_t)URDOS_PROFILE_ENABLED || about->state == (uint8_t)URDOS_PROFILE_DISABLED) &&
            memcmp(about->iccid, iccid, ICCID_LEN) == 0) {
            return slot;
        }
    }
    return URDOS_SLOT_NONE;
}

/* Whether the session's SM-DP+ may run `command` on the profile of `slot` (its RpmConfiguration; none: no Managing SM-DP+ at all). */
static bool allowed(urdos_card *card, const run_state *run, uint16_t slot, urdos_rpm_command command, const uint8_t *tags, size_t tags_len)
{
    uint8_t config[URDOS_RPM_CONFIGURATION_MAX];
    size_t len = 0u;
    const urdos_rsp_certificate *dp = &card->isdr.session.dp_auth;

    return urdos_rpm_configuration_load(card->platform, slot, config, sizeof(config), &len) &&
           urdos_rpm_authorised(config, len, dp->oid, dp->oid_len, run->ci_skid, run->ci_skid_len, command, tags, tags_len);
}

/* One RpmCommandResult laid behind the ones before it in the work buffer: false when it does not fit (resultSizeOverflow). */
static bool result_add(urdos_card *card, run_state *run, const uint8_t *iccid, urdos_der_tag tag, uint32_t value, const uint8_t *raw, size_t raw_len)
{
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;

    if (run->used >= RESULTS_ROOM) {
        return false;
    }
    urdos_der_out_begin(&w, &card->isdr.work[run->used], RESULTS_ROOM - run->used);
    mark = urdos_der_out_mark(&w);
    if (raw != NULL) {
        urdos_der_out_raw(&w, raw, raw_len);
    } else if (tag == CONTEXT_C(0u)) {
        /* contactPcmpResult [0] ContactPcmpResponse: a CHOICE, so explicit; contactPcmpResponseError is its [1]. */
        size_t inner = urdos_der_out_mark(&w);

        urdos_der_out_unsigned(&w, CONTEXT(1u), value);
        urdos_der_out_head(&w, CONTEXT_C(0u), inner);
    } else if (tag == CONTEXT_C(49u) || tag == CONTEXT_C(50u) || tag == CONTEXT_C(51u)) {
        /* EnableProfileResponse, DisableProfileResponse, DeleteProfileResponse: a SEQUENCE of one [0] INTEGER. */
        size_t inner = urdos_der_out_mark(&w);

        urdos_der_out_unsigned(&w, CONTEXT(0u), value);
        urdos_der_out_head(&w, tag, inner);
    } else {
        /* UpdateMetadataResponse '9F2A' and rpmProcessingTerminated (an INTEGER with its own tag). */
        urdos_der_out_unsigned(&w, tag, value);
    }
    if (iccid != NULL) {
        urdos_der_out_value(&w, TAG_ICCID, iccid, ICCID_LEN);
    }
    urdos_der_out_head(&w, TAG_SEQUENCE, mark);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return false;
    }
    memmove(&card->isdr.work[run->used], data, len);
    run->used += len;
    return true;
}

static bool terminated(urdos_card *card, run_state *run, urdos_rpm_termination why)
{
    return result_add(card, run, NULL, TAG_INTEGER, (uint32_t)why, NULL, 0u);
}

/*
 * Enable (clause 3.7.3.1), Disable (3.7.3.2), Delete (3.7.3.3): the result's value, and the marks. A profile the
 * SM-DP+ may not manage is answered as one that is not there: "Error codes to RPM commands do not disclose any
 * information about the existence of a Profile unless the SM-DP+ is authenticated and authorised" (clause 2.10.2).
 */
static uint32_t state_command(urdos_card *card, run_state *run, urdos_rpm_command command, const uint8_t *iccid)
{
    urdos_profile_about target;
    urdos_profile_about current;
    uint16_t slot = profile_of(card, iccid, ICCID_LEN, &target);
    uint16_t current_slot = URDOS_SLOT_NONE;
    bool enabled = false;

    if (slot == URDOS_SLOT_NONE || !allowed(card, run, slot, command, NULL, 0u)) {
        return URDOS_ES10_ENABLE_ICCID_OR_AID_NOT_FOUND;
    }
    /*
     * MEP (register page UX-95): another port's profile, or an Enable sent on a port above 0, whose change would be port 0's
     * (core/src/psmo.c urdos_psmo_other_port); after the authorisation, so that the answer discloses nothing before it.
     */
    if (urdos_psmo_other_port(card, slot, command == URDOS_RPM_ENABLE)) {
        return (command == URDOS_RPM_ENABLE) ? URDOS_ES10_ENABLE_UNDEFINED_ERROR
               : (command == URDOS_RPM_DISABLE) ? URDOS_ES10_DISABLE_UNDEFINED_ERROR
                                                : URDOS_ES10_DELETE_UNDEFINED_ERROR;
    }
    if (urdos_platform_current(card->platform, &current_slot, &enabled) && enabled && urdos_platform_profile_about(card->platform, current_slot, &current)) {
        /* found */
    } else {
        current_slot = URDOS_SLOT_NONE;
    }
    if (command == URDOS_RPM_ENABLE) {
        /* Step 3: "If at least one of them is a Test Profile"; clause 2.10.1: "the enabling or disabling of a Test Profile via RPM SHALL be rejected". */
        if (target.profile_class == URDOS_ES10_CLASS_TEST || (current_slot != URDOS_SLOT_NONE && current.profile_class == URDOS_ES10_CLASS_TEST)) {
            return URDOS_ES10_ENABLE_DISALLOWED_BY_POLICY;
        }
        if (target.state != (uint8_t)URDOS_PROFILE_DISABLED) {
            return URDOS_ES10_ENABLE_PROFILE_NOT_IN_DISABLED_STATE;
        }
        /* Step 5: the rules of the currently Enabled Profile; step 6 (SEP): none enabled, or the enabled one marked "to be disabled". */
        if (current_slot != URDOS_SLOT_NONE && run->off != current_slot) {
            return ((current.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u) ? URDOS_ES10_ENABLE_DISALLOWED_BY_POLICY : URDOS_ES10_ENABLE_UNDEFINED_ERROR;
        }
        run->on = slot;
        return URDOS_ES10_ENABLE_OK;
    }
    if (command == URDOS_RPM_DISABLE) {
        if (target.profile_class == URDOS_ES10_CLASS_TEST) {
            return URDOS_ES10_DISABLE_DISALLOWED_BY_POLICY;
        }
        if (target.state != (uint8_t)URDOS_PROFILE_ENABLED) {
            return URDOS_ES10_DISABLE_PROFILE_NOT_IN_ENABLED_STATE;
        }
        if ((target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u) {
            return URDOS_ES10_DISABLE_DISALLOWED_BY_POLICY;
        }
        run->off = slot;
        return URDOS_ES10_DISABLE_OK;
    }
    /* Delete: "check the Profile Policy Rules of the target Profile"; 4a a disabled profile not marked "to be enabled" goes now. */
    if ((target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR2)) != 0u) {
        return URDOS_ES10_DELETE_DISALLOWED_BY_POLICY;
    }
    if (target.state == (uint8_t)URDOS_PROFILE_DISABLED && run->on != slot) {
        return (urdos_isdr_notify_event(card, slot, URDOS_ES10_EVENT_DELETE) &&
                urdos_platform_profile_drop(card->platform, slot) == URDOS_PLATFORM_OK)
                   ? URDOS_ES10_DELETE_OK
                   : URDOS_ES10_DELETE_UNDEFINED_ERROR;
    }
    /*
     * 4b, an enabled profile marked "to be disabled", is re-marked "to be disabled and
     * deleted": the mark of a deletion is the PSMOs' (core/src/psmo.c), which has no
     * call for it yet: undefinedError until then. 4c, "a result indicating a failure".
     */
    if (target.state == (uint8_t)URDOS_PROFILE_ENABLED && run->off == slot) {
        return URDOS_ES10_DELETE_UNDEFINED_ERROR;
    }
    return URDOS_ES10_DELETE_PROFILE_NOT_IN_DISABLED_STATE;
}

/*
 * List Profile Info (clause 3.7.3.4): the profiles of the ICCID or of the Profile Owner OID their RpmConfiguration
 * names, each kept only where the SM-DP+ is authorised; none found, the empty list. The members of the tag list, or
 * those GetProfilesInfo gives with none (clause 5.7.15). False: the result does not fit.
 */
static bool list_command(urdos_card *card, run_state *run, const urdos_der_item *details, bool *damaged)
{
    urdos_der_item criteria;
    urdos_der_item key;
    urdos_der_item tags;
    urdos_es10_profiles_request members;
    uint8_t synthetic[80];
    reader r;
    reader c;
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t mark;
    size_t at;
    bool by_owner;
    uint16_t slot;

    *damaged = true;
    reader_begin(&r, details->value, details->length);
    if (!reader_take(&r, CONTEXT_C(0u), &criteria)) {
        return true;
    }
    reader_begin(&c, criteria.value, criteria.length);
    by_owner = reader_take(&c, CONTEXT(0u), &key);
    if ((!by_owner && !reader_take(&c, TAG_ICCID, &key)) || !reader_done(&c) || key.length == 0u) {
        return true;
    }
    /* The tag list read as GetProfilesInfo reads it: a 'BF2D' of the tag list alone. */
    at = 0u;
    synthetic[at++] = 0xBFu;
    synthetic[at++] = 0x2Du;
    if (reader_take(&r, TAG_TAG_LIST, &tags)) {
        if (tags.length > sizeof(synthetic) - 6u) {
            return true;
        }
        synthetic[at++] = (uint8_t)(2u + tags.length);
        synthetic[at++] = 0x5Cu;
        synthetic[at++] = (uint8_t)tags.length;
        memcpy(&synthetic[at], tags.value, tags.length);
        at += tags.length;
    } else {
        synthetic[at++] = 0x00u;
    }
    if (!reader_done(&r) || urdos_es10_profiles_decode(synthetic, at, urdos_es10_members_default, &members) != URDOS_ES10_FINE) {
        return true;
    }
    *damaged = false;
    if (run->used >= RESULTS_ROOM) {
        return false;
    }
    urdos_der_out_begin(&w, &card->isdr.work[run->used], RESULTS_ROOM - run->used);
    mark = urdos_der_out_mark(&w);
    for (slot = card->platform->shape.slots; slot > 0u; slot--) {
        urdos_profile_about about;
        urdos_es10_profile profile;

        if (!urdos_platform_profile_about(card->platform, (uint16_t)(slot - 1u), &about) || !about.described ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED) ||
            !allowed(card, run, (uint16_t)(slot - 1u), URDOS_RPM_LIST_PROFILE_INFO, NULL, 0u)) {
            continue;
        }
        if (!by_owner) {
            if (key.length != ICCID_LEN || memcmp(about.iccid, key.value, ICCID_LEN) != 0) {
                continue;
            }
        } else {
            uint8_t config[URDOS_RPM_CONFIGURATION_MAX];
            urdos_der_item whole;
            urdos_der_item owner;
            reader t;

            if (!urdos_rpm_configuration_load(card->platform, (uint16_t)(slot - 1u), config, sizeof(config), &len) ||
                urdos_der_in_whole(config, len, TAG_SEQUENCE, &whole) != URDOS_DER_FITS) {
                continue;
            }
            reader_begin(&t, whole.value, whole.length);
            (void)reader_take(&t, CONTEXT_C(0u), &owner);
            (void)reader_take(&t, CONTEXT(1u), &owner);
            (void)reader_take(&t, CONTEXT(2u), &owner);
            if (!reader_take(&t, CONTEXT(3u), &owner) || owner.length != key.length || memcmp(owner.value, key.value, key.length) != 0) {
                continue;
            }
        }
        memset(&profile, 0, sizeof(profile));
        profile.present = URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE | URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR;
        profile.aid = about.aid;
        profile.aid_len = URDOS_PROFILE_AID_LEN;
        profile.state = (about.state == (uint8_t)URDOS_PROFILE_ENABLED) ? URDOS_ES10_STATE_ENABLED : URDOS_ES10_STATE_DISABLED;
        profile.iccid = about.iccid;
        profile.profile_class = about.profile_class;
        profile.ppr = about.ppr;
        if (urdos_metadata_read(card->platform, (uint16_t)(slot - 1u), members.members, &profile, card->isdr.request, sizeof(card->isdr.request)) !=
            URDOS_PLATFORM_OK) {
            return false;
        }
        urdos_es10_profiles_add(&w, &profile, members.members);
    }
    urdos_es10_profiles_end(&w, mark);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return false;
    }
    /* The listing's response moved to the front of its room, then wrapped as an RpmCommandResult with no ICCID. */
    memmove(card->isdr.request, data, len);
    return result_add(card, run, NULL, 0u, 0u, card->isdr.request, len);
}

/*
 * Update Metadata (clause 3.7.3.5): updateMetadataRequest "coded and processed as defined in section 5.4.1", with the
 * members of ES6 UpdateMetadata the card has (core/src/sd_metadata.c's decoder); the tagList authorises each member.
 */
static uint32_t update_command(urdos_card *card, run_state *run, const urdos_der_item *iccid, const urdos_der_item *request)
{
    urdos_profile_about about;
    urdos_es6_update update;
    uint8_t tags[32];
    size_t tags_len = 0u;
    size_t at = 0u;
    uint16_t slot = profile_of(card, iccid->value, iccid->length, &about);
    urdos_der_item member;

    if (slot == URDOS_SLOT_NONE) {
        return URDOS_RPM_UPDATE_COMMAND_ERROR;
    }
    /* The tags of the request's members, for the tagList. */
    while (at < request->length && urdos_der_in_next(request->value, request->length, &at, &member) == URDOS_DER_IN_ITEM) {
        size_t n = tag_length(member.whole, member.whole_length);

        if (n == 0u || tags_len + n > sizeof(tags)) {
            return URDOS_RPM_UPDATE_COMMAND_ERROR;
        }
        memcpy(&tags[tags_len], member.whole, n);
        tags_len += n;
    }
    if (at != request->length || !allowed(card, run, slot, URDOS_RPM_UPDATE_METADATA, tags, tags_len)) {
        return URDOS_RPM_UPDATE_COMMAND_ERROR;
    }
    if (urdos_es6_update_decode(request->whole, request->whole_length, &update) != URDOS_SW_OK) {
        return URDOS_RPM_UPDATE_COMMAND_ERROR;
    }
    if ((update.set | update.remove) != 0u && urdos_metadata_update(card->platform, slot, &update.values, update.set, update.remove) != URDOS_PLATFORM_OK) {
        return URDOS_RPM_UPDATE_UNDEFINED_ERROR;
    }
    if (update.has_ppr && urdos_platform_profile_describe(card->platform, slot, about.iccid, about.profile_class, (uint8_t)update.ppr) != URDOS_PLATFORM_OK) {
        return URDOS_RPM_UPDATE_UNDEFINED_ERROR;
    }
    return URDOS_RPM_UPDATE_OK;
}

/*
 * One RpmCommand: its result added, and whether the package goes on. `stop` for a failure without continueOnFailure
 * and for every termination (clause 2.10.1: "On the execution failure of an RPM Command: if continueOnFailure is
 * present, then the eUICC SHALL continue ... Otherwise, the eUICC SHALL stop processing").
 */
static void one_command(urdos_card *card, run_state *run, const urdos_der_item *command, bool *stop)
{
    urdos_der_item item;
    urdos_der_item details;
    urdos_der_item iccid;
    urdos_der_item request;
    reader r;
    reader d;
    bool go_on;
    uint32_t value;

    *stop = true;
    if (command->tag != TAG_SEQUENCE) {
        (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
        return;
    }
    reader_begin(&r, command->value, command->length);
    go_on = reader_take(&r, CONTEXT(0u), &item);
    if ((go_on && item.length != 0u) || !r.has_next) {
        (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
        return;
    }
    details = r.next;
    (void)reader_take(&r, details.tag, &details);
    /* "RPM Command 'Contact PCMP' SHALL NOT be followed by any other RPM Command ... rejected with error commandAfterContactPcmp." */
    if (run->contact) {
        (void)terminated(card, run, URDOS_RPM_COMMAND_AFTER_CONTACT_PCMP);
        return;
    }
    if (!reader_done(&r) || URDOS_DER_FORM(details.tag) != URDOS_DER_CONTEXT_CONSTRUCTED) {
        (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
        return;
    }
    switch (URDOS_DER_NUMBER(details.tag)) {
    case URDOS_RPM_ENABLE:
    case URDOS_RPM_DISABLE:
    case URDOS_RPM_DELETE:
        reader_begin(&d, details.value, details.length);
        if (!reader_take(&d, TAG_ICCID, &iccid) || iccid.length != ICCID_LEN || !reader_done(&d)) {
            (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
            return;
        }
        /* "only one Enable command, or only one Disable command, or only one Disable command followed by only one Enable command". */
        if ((URDOS_DER_NUMBER(details.tag) == URDOS_RPM_ENABLE && run->enabled) ||
            (URDOS_DER_NUMBER(details.tag) == URDOS_RPM_DISABLE && (run->disabled || run->enabled))) {
            (void)terminated(card, run, URDOS_RPM_COMMANDS_WITH_REFRESH_EXCEEDED);
            return;
        }
        run->enabled = run->enabled || URDOS_DER_NUMBER(details.tag) == URDOS_RPM_ENABLE;
        run->disabled = run->disabled || URDOS_DER_NUMBER(details.tag) == URDOS_RPM_DISABLE;
        value = state_command(card, run, (urdos_rpm_command)URDOS_DER_NUMBER(details.tag), iccid.value);
        if (!result_add(card, run, iccid.value, CONTEXT_C(COMMAND[URDOS_DER_NUMBER(details.tag) - 1u].result), value, NULL, 0u)) {
            (void)terminated(card, run, URDOS_RPM_RESULT_SIZE_OVERFLOW);
            return;
        }
        *stop = value != 0u && !go_on;
        return;
    case URDOS_RPM_LIST_PROFILE_INFO: {
        bool damaged = false;

        if (!list_command(card, run, &details, &damaged)) {
            (void)terminated(card, run, URDOS_RPM_RESULT_SIZE_OVERFLOW);
            return;
        }
        if (damaged) {
            (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
            return;
        }
        *stop = false;
        return;
    }
    case URDOS_RPM_UPDATE_METADATA:
        reader_begin(&d, details.value, details.length);
        if (!reader_take(&d, TAG_ICCID, &iccid) || iccid.length != ICCID_LEN || !reader_take(&d, CONTEXT_C(42u), &request) || !reader_done(&d)) {
            (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
            return;
        }
        value = update_command(card, run, &iccid, &request);
        if (!result_add(card, run, iccid.value, CONTEXT(42u), value, NULL, 0u)) {
            (void)terminated(card, run, URDOS_RPM_RESULT_SIZE_OVERFLOW);
            return;
        }
        *stop = value != 0u && !go_on;
        return;
    case URDOS_RPM_CONTACT_PCMP:
        /*
         * Clause 3.7.3.6 step 0: "If the eUICC does not support the RPM Command 'Contact PCMP', the ISD-R SHALL proceed
         * to step (5) with a result indicating unknownOrDamagedCommand": the LPA Proxy is not
         * built, so no profile has an LPR Configuration to give its PCMP address from.
         */
        run->contact = true;
        (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
        return;
    default:
        (void)terminated(card, run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
        return;
    }
}

/* LoadRpmPackageResultNotSigned: [1] { transactionId [0], loadRpmPackageErrorCodeNotSigned }. */
static urdos_sw not_signed(urdos_der_out *out, const uint8_t *transaction_id, size_t transaction_id_len, urdos_rpm_unsigned_error code)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_der_out_unsigned(out, TAG_INTEGER, (uint32_t)code);
    urdos_der_out_value(out, CONTEXT(0u), transaction_id, transaction_id_len);
    urdos_der_out_head(out, CONTEXT_C(1u), mark);
    urdos_der_out_head(out, CONTEXT_C(68u), mark);
    return URDOS_SW_OK;
}

/* The card's signature with SK.EUICC.SIG of the session's curve ("selected during the RPM Download procedure", clause 2.10.2). */
static bool card_sign(urdos_card *card, const uint8_t *data, size_t len, const uint8_t *more, size_t more_len, uint8_t *signature)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    bool ok = urdos_platform_key_get(card->platform, card->isdr.session.curve, key) &&
              urdos_rsp_sign((urdos_rsp_curve)card->isdr.session.curve, key, data, len, more, more_len, urdos_isdr_blind, card, signature) ==
                  URDOS_RSP_OK;

    urdos_wipe(key, sizeof(key));
    return ok;
}

urdos_sw urdos_rpm_load_package(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_rsp_session *s = &card->isdr.session;
    urdos_der_item whole;
    urdos_der_item signed3;
    urdos_der_item signature;
    urdos_der_item transaction;
    urdos_der_item package;
    urdos_der_item item;
    uint8_t object[SIGNATURE_OBJECT];
    const uint8_t *signature1;
    size_t signature1_len = 0u;
    uint8_t smdp_signature[SIGNATURE_OBJECT];
    size_t smdp_signature_len;
    uint8_t transaction_id[URDOS_ES10_TRANSACTION_ID_MAX];
    size_t transaction_id_len = 0u;
    uint32_t error = 0u;
    uint32_t seq = 0u;
    run_state run;
    reader r;
    reader q;
    size_t mark;
    size_t inner;
    size_t at;
    size_t len = 0u;
    uint8_t *place;
    const uint8_t *data;

    /* LoadRpmPackageRequest ::= [68] SEQUENCE { smdpSigned3, smdpSignature3 '5F37', targetEsimPort INTEGER OPTIONAL }. */
    if (urdos_der_in_whole(card->isdr.request, request_len, CONTEXT_C(68u), &whole) != URDOS_DER_FITS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    reader_begin(&r, whole.value, whole.length);
    if (!reader_take(&r, TAG_SEQUENCE, &signed3) || !reader_take(&r, TAG_SIGNATURE, &signature)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* targetEsimPort is MEP's (C21): read and passed over; a change is for the command's eSIM Port (state_command). */
    (void)reader_take(&r, TAG_INTEGER, &item);
    reader_begin(&q, signed3.value, signed3.length);
    if (!reader_done(&r) || !reader_take(&q, CONTEXT(0u), &transaction) || transaction.length == 0u ||
        transaction.length > sizeof(transaction_id) || !reader_take(&q, CONTEXT_C(1u), &package) || signature.whole_length > sizeof(smdp_signature)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    (void)reader_take(&q, CONTEXT(2u), &item); /* rpmPending: the LPAd's, "to chain multiple RSP Sessions" */
    if (!reader_done(&q)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(transaction_id, transaction.value, transaction.length);
    transaction_id_len = transaction.length;
    /* "Verify that the SM-DP+ has been previously authenticated. Otherwise, the eUICC SHALL return an unsigned error code noSession." */
    if (s->state != URDOS_RSP_AUTHENTICATED) {
        (void)not_signed(out, transaction_id, transaction_id_len, URDOS_RPM_UNSIGNED_NO_SESSION);
        urdos_rsp_end(card);
        return URDOS_SW_OK;
    }
    /* "Verify smdpSignature3 using the PK.DPauth.SIG": over smdpSigned3 and euiccSignature1 ("created on the concatenated data objects"). */
    signature1 = urdos_es10_signature_object(object, sizeof(object), s->signature1, sizeof(s->signature1), &signature1_len);
    if (signature1 == NULL || urdos_rsp_signature_verify(&s->dp_auth.key, signed3.whole, signed3.whole_length, signature1, signature1_len,
                                                         signature.value, signature.length) != URDOS_RSP_OK) {
        error = URDOS_RPM_SIGNED_INVALID_SIGNATURE;
    } else if (transaction.length != s->transaction_id_len || memcmp(transaction.value, s->transaction_id, transaction.length) != 0) {
        /* "In case of the error invalidTransactionId, the transactionId ... SHALL be set to the value from the AuthenticateServerRequest." */
        error = URDOS_RPM_SIGNED_INVALID_TRANSACTION_ID;
        memcpy(transaction_id, s->transaction_id, s->transaction_id_len);
        transaction_id_len = s->transaction_id_len;
    }
    smdp_signature_len = signature.whole_length;
    memcpy(smdp_signature, signature.whole, smdp_signature_len);
    memset(&run, 0, sizeof(run));
    run.off = URDOS_SLOT_NONE;
    run.on = URDOS_SLOT_NONE;
    /* The CI that verified CERT.DPauth.SIG (urdos/rsp_pki.h: `ci` is its place among the CI keys), for allowedCiPKId. */
    {
        uint8_t records[4u * URDOS_PLATFORM_CI_RECORD];
        size_t records_len = 0u;

        if (urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records), &records_len) &&
            ((size_t)s->dp_auth.ci + 1u) * URDOS_PLATFORM_CI_RECORD <= records_len) {
            const uint8_t *record = &records[(size_t)s->dp_auth.ci * URDOS_PLATFORM_CI_RECORD];

            run.ci_skid_len = (record[1] <= sizeof(run.ci_skid)) ? record[1] : sizeof(run.ci_skid);
            memcpy(run.ci_skid, &record[2], run.ci_skid_len);
        }
    }
    if (error == 0u) {
        if (package.length > URDOS_RPM_PACKAGE_MAX || package.length > sizeof(card->isdr.results)) {
            /* "If the eUICC receives an RpmPackage too large to handle, it SHALL reject it with error code commandPackageTooLarge." */
            (void)terminated(card, &run, URDOS_RPM_COMMAND_PACKAGE_TOO_LARGE);
        } else {
            bool stop = false;
            size_t package_len = package.length;

            memcpy(card->isdr.results, package.value, package_len);
            at = 0u;
            while (!stop && at < package_len) {
                urdos_der_item command;

                if (urdos_der_in_next(card->isdr.results, package_len, &at, &command) != URDOS_DER_IN_ITEM) {
                    (void)terminated(card, &run, URDOS_RPM_UNKNOWN_OR_DAMAGED_COMMAND);
                    break;
                }
                one_command(card, &run, &command, &stop);
            }
        }
        /*
         * The marks of Disable and Enable together (clause 3.7.3 step 3b: "Enabling or Disabling via RPM always uses
         * REFRESH"), carried out at the TERMINAL RESPONSE or the reset (urdos_isdr_refresh_ended, card.c). A mark the
         * registry refuses undoes the package's changes: undefinedError.
         */
        if ((run.off != URDOS_SLOT_NONE || run.on != URDOS_SLOT_NONE) &&
            urdos_platform_mark_switch(card->platform, run.off, run.on, false) !=
                URDOS_PLATFORM_OK) {
            urdos_rsp_end(card);
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    /* The number of the result, from the one counter of every notification (clause 2.10.2: "in order of their Sequence Number"). */
    if (urdos_notify_take_sequence(card->platform, &seq) != URDOS_NOTIFY_OK) {
        urdos_tx_doom(&card->platform->tx);
        urdos_rsp_end(card);
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* LoadRpmPackageResultSigned [0] { loadRpmPackageResultDataSigned [0], euiccSignRPR [1] }, written from its end. */
    mark = urdos_der_out_mark(out);
    inner = urdos_der_out_mark(out);
    place = urdos_der_out_room(out, URDOS_RSP_SIGNATURE_LEN);
    urdos_der_out_head(out, CONTEXT(1u), inner);
    inner = urdos_der_out_mark(out);
    {
        size_t final = urdos_der_out_mark(out);

        if (error != 0u) {
            urdos_der_out_unsigned(out, TAG_INTEGER, error);
        } else {
            size_t list = urdos_der_out_mark(out);

            urdos_der_out_raw(out, card->isdr.work, run.used);
            urdos_der_out_head(out, TAG_SEQUENCE, list);
        }
        urdos_der_out_head(out, CONTEXT_C(2u), final);
    }
    urdos_der_out_value(out, TAG_OID, s->dp_auth.oid, s->dp_auth.oid_len);
    {
        /* NotificationMetadata [47]: seqNumber [0], profileManagementOperation [1] loadRpmPackageResult(7), the SM-DP+'s address. */
        size_t metadata = urdos_der_out_mark(out);

        urdos_der_out_value(out, TAG_UTF8, s->address, s->address_len);
        urdos_der_out_bits_mask(out, CONTEXT(1u), 1u << URDOS_RPM_EVENT_RESULT);
        urdos_der_out_unsigned(out, CONTEXT(0u), seq);
        urdos_der_out_head(out, CONTEXT_C(47u), metadata);
    }
    urdos_der_out_value(out, CONTEXT(0u), transaction_id, transaction_id_len);
    urdos_der_out_head(out, CONTEXT_C(0u), inner);
    data = urdos_der_out_data(out, &len);
    /* "euiccSignRPR SHALL apply on the concatenated data objects loadRpmPackageResultDataSigned and smdpSignature3". */
    if (data == NULL || place == NULL || len < 2u + URDOS_RSP_SIGNATURE_LEN ||
        !card_sign(card, data, len - 2u - URDOS_RSP_SIGNATURE_LEN, smdp_signature, smdp_signature_len, place)) {
        urdos_tx_doom(&card->platform->tx);
        urdos_rsp_end(card);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_der_out_head(out, CONTEXT_C(0u), mark);
    urdos_der_out_head(out, CONTEXT_C(68u), mark);
    data = urdos_der_out_data(out, &len);
    /*
     * "A signed Load RPM Package Result SHALL be kept by the eUICC ... until explicitly deleted by the LPA", room made
     * "in order of their Sequence Number, beginning with the lowest" (clause 2.10.2): kept with the results.
     */
    if (data == NULL || urdos_notify_keep_result(card->platform, URDOS_NOTIFY_RPM_RESULT, seq, URDOS_ES10_EVENT_INSTALL, data, len) == URDOS_NOTIFY_STORAGE) {
        urdos_tx_doom(&card->platform->tx);
        urdos_rsp_end(card);
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* "The eUICC SHALL end the RSP Session in any case after processing this function." */
    urdos_rsp_end(card);
    if (run.off != URDOS_SLOT_NONE || run.on != URDOS_SLOT_NONE) {
        card->toolkit.refresh_owed = !urdos_isdr_issue_refresh(card);
    }
    return URDOS_SW_OK;
}
