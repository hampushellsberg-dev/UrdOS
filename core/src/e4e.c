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
 * UrdOS: the LPAe with its LUIe using E4E (GSMA SGP.22 v3.1 clause 5.11.3, pages 381 to
 * 386; coverage row A96 b7). urdos/e4e.h says what is built and what is not.
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"
#include "urdos/der_out.h"
#include "urdos/e4e.h"
#include "urdos/es10_profile.h"
#include "urdos/isdr.h"
#include "urdos/metadata.h"
#include "urdos/platform.h"

#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONSTRUCTED(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
/* Iccid ::= [APPLICATION 26] OCTET STRING (SIZE(10)): '5A'. */
#define TAG_ICCID URDOS_DER_TAG(0x40u, 26u)
/* E4EResponse ::= [PRIVATE 4] SEQUENCE: 'E4'. */
#define TAG_E4E URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 4u)
/* profileState [112] ProfileState: '9F70'. */
#define TAG_PROFILE_STATE CONTEXT(112u)
/* The LPAe PIN: "UTF8String (SIZE(4..8))"; changeConfirmationPin "UTF8String (SIZE(9..17))". */
#define PIN_MIN 4u
#define PIN_MAX 8u
/* REFRESH "Application Update" (TS 102 223 v18.3 clause 8.6: '0A'), its profile bit (clause 5.2: byte 35 b4, class "af"). */
#define REFRESH_APPLICATION_UPDATE 0x0Au
#define CLASS_AF_BYTE 35u
#define CLASS_AF_BIT 4u
/* The COMPREHENSION-TLV tags of TS 101 220 v19 Table 7.23: AID '2F', Application specific refresh data '3B'; CR set. */
#define CR 0x80u
#define CTLV_AID 0x2Fu
#define CTLV_APPLICATION_REFRESH_DATA 0x3Bu
/*
 * What the E4EResponse may take in a REFRESH: a proactive command of URDOS_PROACTIVE_MAX octets less its 'D0' head (3),
 * the Command details (5), the Device identities (4), the AID of the ISD-R (18) and the '3B' head (3).
 */
#define RESPONSE_ROOM (URDOS_PROACTIVE_MAX - 3u - 5u - 4u - 18u - 3u)

static const uint8_t ISD_R[URDOS_SD_AID_LEN] = URDOS_ISD_R_AID;

/* One UTF8String member whose characters are within [least, most]. */
static bool utf8_within(const urdos_der_item *item, size_t least, size_t most)
{
    size_t characters = 0u;

    return urdos_utf8(item->value, item->length, &characters) && characters >= least && characters <= most;
}

/* SEQUENCE { iccid [APPLICATION 26] Iccid } and a pinCode [pin_tag] OPTIONAL after it (pin_tag 0xFF: none in the type). */
static bool iccid_members(const uint8_t *value, size_t len, bool iccid_optional, uint32_t pin_number, urdos_e4e_request *r)
{
    urdos_der_tag members[2];
    size_t count = 0u;
    urdos_der_walk w;
    urdos_der_item item;

    members[count++] = TAG_ICCID;
    urdos_der_walk_begin(&w, value, len);
    if (urdos_der_walk_take(&w, TAG_ICCID, &item)) {
        if (item.length != URDOS_ES10_ICCID) {
            return false;
        }
        r->iccid = item.value;
    } else if (!iccid_optional) {
        return false;
    }
    if (pin_number != 0xFFu) {
        members[count++] = CONTEXT(pin_number);
        if (urdos_der_walk_take(&w, CONTEXT(pin_number), &item)) {
            if (!utf8_within(&item, PIN_MIN, PIN_MAX)) {
                return false;
            }
            r->has_pin = true;
        }
    }
    return urdos_der_walk_end(&w, members, count, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

bool urdos_e4e_decode(const uint8_t *value, size_t len, urdos_e4e_request *r)
{
    urdos_der_item alt;
    urdos_der_item item;
    urdos_der_walk w;
    uint32_t number;
    bool constructed;

    memset(r, 0, sizeof(*r));
    r->function = 0xFFu;
    if (value == NULL || urdos_der_in_single(value, len, &alt) != URDOS_DER_FITS ||
        (URDOS_DER_FORM(alt.tag) != URDOS_DER_CONTEXT && URDOS_DER_FORM(alt.tag) != URDOS_DER_CONTEXT_CONSTRUCTED)) {
        return false;
    }
    number = URDOS_DER_NUMBER(alt.tag);
    constructed = URDOS_DER_IS_CONSTRUCTED(alt.tag);
    switch (number) {
    case URDOS_E4E_START_DOWNLOAD: {
        /* startDownload [0] SEQUENCE { activationCode [0] UTF8String (SIZE(0..255)) }. */
        static const urdos_der_tag members[] = { CONTEXT(0u) };

        if (!constructed) {
            return false;
        }
        urdos_der_walk_begin(&w, alt.value, alt.length);
        if (!urdos_der_walk_take(&w, members[0], &item) || !utf8_within(&item, 0u, 255u) ||
            urdos_der_walk_end(&w, members, 1u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
            return false;
        }
        r->text = item.value;
        r->text_len = (uint16_t)item.length;
        break;
    }
    case URDOS_E4E_CONFIRM_DOWNLOAD: {
        /* confirmDownload [1] SEQUENCE { enable [0] NULL OPTIONAL, confirmationCode [1] UTF8String OPTIONAL, pinCode [2] (SIZE(4..8)) OPTIONAL }. */
        static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT(2u) };

        if (!constructed) {
            return false;
        }
        urdos_der_walk_begin(&w, alt.value, alt.length);
        if (urdos_der_walk_take(&w, members[0], &item)) {
            if (!urdos_der_in_null(item.value, item.length)) {
                return false;
            }
            r->enable = true;
        }
        if (urdos_der_walk_take(&w, members[1], &item)) {
            if (!utf8_within(&item, 0u, 0xFFFFu)) {
                return false;
            }
            r->text = item.value;
            r->text_len = (uint16_t)item.length;
        }
        if (urdos_der_walk_take(&w, members[2], &item)) {
            if (!utf8_within(&item, PIN_MIN, PIN_MAX)) {
                return false;
            }
            r->has_pin = true;
        }
        if (urdos_der_walk_end(&w, members, 3u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
            return false;
        }
        break;
    }
    case URDOS_E4E_LIST_PROFILES:
    case URDOS_E4E_CANCEL_SESSION:
        /* listProfiles [2] NULL, cancelSession [11] NULL. */
        if (constructed || !urdos_der_in_null(alt.value, alt.length)) {
            return false;
        }
        break;
    case URDOS_E4E_ENABLE_PROFILE:
    case URDOS_E4E_DISABLE_PROFILE:
        /* enableProfile [3], disableProfile [4]: SEQUENCE { iccid [APPLICATION 26] Iccid }. */
        if (!constructed || !iccid_members(alt.value, alt.length, false, 0xFFu, r)) {
            return false;
        }
        break;
    case URDOS_E4E_DELETE_PROFILE:
        /* deleteProfile [5] SEQUENCE { iccid, pinCode [1] UTF8String (SIZE(4..8)) OPTIONAL }. */
        if (!constructed || !iccid_members(alt.value, alt.length, false, 1u, r)) {
            return false;
        }
        break;
    case URDOS_E4E_EUICC_MEM_RESET:
    case URDOS_E4E_CONFIRM_RPM_PACKAGE: {
        /* euiccMemReset [6], confirmRpmPackage [10]: SEQUENCE { pinCode [0] UTF8String (SIZE(4..8)) OPTIONAL }. */
        static const urdos_der_tag members[] = { CONTEXT(0u) };

        if (!constructed) {
            return false;
        }
        urdos_der_walk_begin(&w, alt.value, alt.length);
        if (urdos_der_walk_take(&w, members[0], &item)) {
            if (!utf8_within(&item, PIN_MIN, PIN_MAX)) {
                return false;
            }
            r->has_pin = true;
        }
        if (urdos_der_walk_end(&w, members, 1u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
            return false;
        }
        break;
    }
    case URDOS_E4E_CHANGE_CONFIRMATION_PIN:
        /* changeConfirmationPin [7] UTF8String (SIZE(9..17)): "the old PIN followed by the new PIN, separated by a semicolon". */
        if (constructed || !utf8_within(&alt, 9u, 17u)) {
            return false;
        }
        r->text = alt.value;
        r->text_len = (uint16_t)alt.length;
        break;
    case URDOS_E4E_SET_RPM_ALLOW:
        /* setRpmAllow [8] BOOLEAN. */
        if (constructed || !urdos_der_in_boolean(alt.value, alt.length, &r->enable)) {
            return false;
        }
        break;
    case URDOS_E4E_POLL_RPM_PACKAGE:
        /* pollRpmPackage [9] SEQUENCE { iccid [APPLICATION 26] Iccid OPTIONAL }. */
        if (!constructed || !iccid_members(alt.value, alt.length, true, 0xFFu, r)) {
            return false;
        }
        break;
    default:
        /* No alternative of the CHOICE: a CHOICE of a module with EXTENSIBILITY IMPLIED may get one, which this card does not know. */
        return false;
    }
    r->function = (uint8_t)number;
    return true;
}

size_t urdos_e4e_encode(uint8_t result, uint8_t response, const uint8_t *data, size_t data_len, uint8_t *out, size_t cap)
{
    uint8_t buffer[URDOS_PROACTIVE_MAX];
    urdos_der_out w;
    const uint8_t *written;
    size_t len = 0u;
    size_t mark;
    bool known = false;

#define URDOS_E4E_RESULT_KNOWN(value, name) known = known || result == (value);
    URDOS_E4E_RESULTS(URDOS_E4E_RESULT_KNOWN)
#undef URDOS_E4E_RESULT_KNOWN
    /* resultData's alternatives: [0], [3], [4], [5] (page 384). */
    if (!known || (response != URDOS_E4E_NO_RESPONSE && response != 0u && response != 3u && response != 4u && response != 5u)) {
        return 0u;
    }
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    if (response != URDOS_E4E_NO_RESPONSE) {
        size_t data_mark = urdos_der_out_mark(&w);
        size_t choice_mark;

        if (data_len > 0u) {
            urdos_der_out_raw(&w, data, data_len);
        }
        urdos_der_out_head(&w, CONSTRUCTED(response), data_mark);
        /* resultData [1] CHOICE: a tagged CHOICE is tagged explicitly (ITU-T X.680 (02/2021) clause 31.2.7 c). */
        choice_mark = data_mark;
        urdos_der_out_head(&w, CONSTRUCTED(1u), choice_mark);
    }
    urdos_der_out_unsigned(&w, CONTEXT(0u), result);
    urdos_der_out_head(&w, TAG_E4E, mark);
    written = urdos_der_out_data(&w, &len);
    if (!w.ok || written == NULL || len > cap) {
        return 0u;
    }
    memmove(out, written, len);
    return len;
}

bool urdos_e4e_active(const urdos_card *card)
{
    return card != NULL && card->terminal.capability_received && card->terminal.has_sgp22 && card->terminal.sgp22_len > 0u &&
           (card->terminal.sgp22[0] & URDOS_E4E_DEVICE_BIT) != 0u && urdos_terminal_offers(card, CLASS_AF_BYTE, CLASS_AF_BIT);
}

bool urdos_e4e_takes(const urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len)
{
    urdos_e4e_request r;

    /*
     * SGP.02's use of the tag: "the first byte of the value part of the TLV is limited to '00' to '03'" (page 382). Such a
     * value never reads as an E4ERequest, whose alternatives are context-specific ('80' to 'AB'), so the decoding sets the
     * two apart.
     */
    return tag == URDOS_E4E_TAG && urdos_e4e_active(card) && urdos_e4e_decode(value, len, &r);
}

/* The E4EResponse in a REFRESH "Application Update" with the ISD-R's AID (clause 5.11.3, page 383); false: not issued. */
static bool respond(urdos_card *card, uint8_t result, uint8_t response, const uint8_t *data, size_t data_len)
{
    uint8_t e4e[RESPONSE_ROOM];
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t at = 0u;
    size_t n = urdos_e4e_encode(result, response, data, data_len, e4e, sizeof(e4e));

    /* "Refresh enforcement policy SHALL be absent"; no File List for this mode (TS 102 223 v18.3 clause 6.6.13). */
    return n > 0u && urdos_ctlv_put(objects, sizeof(objects), &at, CR | CTLV_AID, ISD_R, sizeof(ISD_R)) &&
           urdos_ctlv_put(objects, sizeof(objects), &at, CTLV_APPLICATION_REFRESH_DATA, e4e, (uint16_t)n) &&
           urdos_proactive_issue(card, URDOS_E4E_OWNER, URDOS_CAT_REFRESH, REFRESH_APPLICATION_UPDATE, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

/* The longest head of `s` (UTF-8 whole) that is whole characters and at most `room` octets. */
static size_t utf8_head(const uint8_t *s, size_t len, size_t room)
{
    size_t at = 0u;

    while (at < len) {
        size_t n = urdos_utf8_character(&s[at], len - at);

        if (n == 0u || at + n > room) {
            break;
        }
        at += n;
    }
    return at;
}

/*
 * listProfilesResponse's entries, "a list of all Profiles on the eUICC" (page 386) in the slots' order: iccid, profileState,
 * serviceProviderName, profileName, the names cut to whole characters so that the response fits ("the eUICC MAY truncate
 * these names so that the response fits into one APDU"), each profile given the same room for its names. False when the
 * profiles do not fit even with empty names; no profile is the empty list.
 */
static bool list_entries(urdos_card *card, uint8_t *out, size_t cap, size_t *len)
{
    /* SEQUENCE (3: its content may pass 127 octets), iccid (12), profileState (4), the names' heads (2 + 2): 23 octets and the names. */
    enum { ENTRY_FIXED = 23u, NAME_SHORT = 127u };
    static const uint8_t none[1] = { 0u };
    const urdos_platform *platform = card->platform;
    uint8_t names[4u * URDOS_ES10_PROVIDER_CHARACTERS + 4u * URDOS_ES10_NAME_CHARACTERS + 16u];
    urdos_der_out w;
    const uint8_t *written;
    size_t count = 0u;
    size_t room;
    uint16_t slot;

    *len = 0u;
    for (slot = 0u; slot < platform->shape.slots; slot++) {
        urdos_profile_about about;

        if (urdos_platform_profile_about(platform, slot, &about) && about.described &&
            (about.state == (uint8_t)URDOS_PROFILE_ENABLED || about.state == (uint8_t)URDOS_PROFILE_DISABLED)) {
            count++;
        }
    }
    if (count == 0u) {
        return true;
    }
    if (count * ENTRY_FIXED > cap) {
        return false;
    }
    /* The octets each profile's two names may take together, each name within one length octet. */
    room = (cap - count * ENTRY_FIXED) / count;
    urdos_der_out_begin(&w, out, cap);
    /* Written from the last to the first, so that the list is in the slots' order. */
    for (slot = platform->shape.slots; slot > 0u; slot--) {
        urdos_profile_about about;
        urdos_es10_profile profile;
        size_t mark;
        size_t provider = 0u;
        size_t name = 0u;

        if (!urdos_platform_profile_about(platform, (uint16_t)(slot - 1u), &about) || !about.described ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        memset(&profile, 0, sizeof(profile));
        if (urdos_metadata_read(platform, (uint16_t)(slot - 1u), URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME, &profile, names, sizeof(names)) ==
            URDOS_PLATFORM_OK) {
            if (profile.provider != NULL) {
                provider = utf8_head(profile.provider, profile.provider_len, (room / 2u < NAME_SHORT) ? room / 2u : NAME_SHORT);
            }
            if (profile.name != NULL) {
                name = utf8_head(profile.name, profile.name_len, (room - provider < NAME_SHORT) ? room - provider : NAME_SHORT);
            }
        }
        mark = urdos_der_out_mark(&w);
        urdos_der_out_value(&w, CONTEXT(18u), (name > 0u) ? profile.name : none, name);
        urdos_der_out_value(&w, CONTEXT(17u), (provider > 0u) ? profile.provider : none, provider);
        urdos_der_out_unsigned(&w, TAG_PROFILE_STATE, (about.state == (uint8_t)URDOS_PROFILE_ENABLED) ? URDOS_ES10_STATE_ENABLED : URDOS_ES10_STATE_DISABLED);
        urdos_der_out_value(&w, TAG_ICCID, about.iccid, URDOS_PROFILE_ICCID_LEN);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    }
    written = urdos_der_out_data(&w, len);
    if (!w.ok || written == NULL) {
        *len = 0u;
        return false;
    }
    memmove(out, written, *len);
    return true;
}

/* One ES10c function of the ISD-R in process (urdos_isdr_function), its result read back: 0xFFFFFFFF when none reads. */
static uint32_t es10c(urdos_card *card, uint32_t tag_number, const uint8_t *request, size_t len)
{
    urdos_isdr_es10 *function = urdos_isdr_function(tag_number);
    uint8_t response[32];
    urdos_der_out out;
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_walk w;
    const uint8_t *written;
    size_t written_len = 0u;
    int64_t value = 0;

    if (function == NULL || len > sizeof(card->isdr.request)) {
        return 0xFFFFFFFFu;
    }
    memcpy(card->isdr.request, request, len);
    card->isdr.case3 = false;
    /* As the ISD-R's dispatch does before each function: a memory reset's REFRESH mode belongs to the command that sets it. */
    card->isdr.refresh_reset = false;
    urdos_der_out_begin(&out, response, sizeof(response));
    if (function(card, len, &out) != URDOS_SW_OK) {
        urdos_isdr_clear(card);
        return 0xFFFFFFFFu;
    }
    urdos_isdr_clear(card);
    written = urdos_der_out_data(&out, &written_len);
    /* 'BF3x' { [0] INTEGER } (clauses 5.7.16 to 5.7.19). */
    if (!out.ok || written == NULL || urdos_der_in_whole(written, written_len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, tag_number), &whole) != URDOS_DER_FITS) {
        return 0xFFFFFFFFu;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, CONTEXT(0u), &item) || urdos_der_in_integer(item.value, item.length, &value) != URDOS_DER_INTEGER_VALUE || value < 0 ||
        value > 0xFFFF) {
        return 0xFFFFFFFFu;
    }
    return (uint32_t)value;
}

/*
 * The ES10c results in E4EResultCode: ok success; iccidOrAidNotFound(1) errorProfileRef; the state the
 * function wants not there (2) errorAlreadyEnabled for enabling, errorAlreadyDisabled for disabling; catBusy(5) errorBusy;
 * every other (disallowedByPolicy, wrongProfileReenabling, a profile that is enabled for deleting, undefinedError, and
 * SGP.22 v3.1's commandError and disallowedByEnterpriseRule) undefinedError, E4EResultCode having none of them.
 */
static uint8_t e4e_result(uint8_t function, uint32_t result)
{
    if (result == 0u) {
        return URDOS_E4E_SUCCESS;
    }
    if (result == 1u && function != URDOS_E4E_EUICC_MEM_RESET) {
        return URDOS_E4E_ERROR_PROFILE_REF;
    }
    if (result == 1u) {
        /* eUICCMemoryReset's nothingToDelete: the memory holds no profile the reset deletes, which is what was asked. */
        return URDOS_E4E_SUCCESS;
    }
    if (result == 2u && function == URDOS_E4E_ENABLE_PROFILE) {
        return URDOS_E4E_ERROR_ALREADY_ENABLED;
    }
    if (result == 2u && function == URDOS_E4E_DISABLE_PROFILE) {
        return URDOS_E4E_ERROR_ALREADY_DISABLED;
    }
    if (result == 5u) {
        return URDOS_E4E_ERROR_BUSY;
    }
    return URDOS_E4E_UNDEFINED_ERROR;
}

/* A change of the enabled profile marked and waiting for its REFRESH, or a REFRESH owed (core/src/isdr.c's own test). */
static bool change_waits(const urdos_card *card)
{
    uint16_t off = 0u;
    uint16_t on = 0u;

    return urdos_platform_marked(card->platform, &off, &on) || card->refresh_due || card->toolkit.refresh_owed;
}

urdos_sw urdos_e4e_envelope(urdos_card *card, const uint8_t *value, uint16_t len)
{
    urdos_e4e_request r;
    uint8_t request[24];
    uint8_t entries[RESPONSE_ROOM];
    size_t n = 0u;
    uint32_t result;
    uint8_t code;

    if (!urdos_e4e_decode(value, len, &r)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    /*
     * The answers go out as proactive commands, and the ES10c functions use the ISD-R's request buffer: with the slot taken,
     * or a request of the ISD-R's being put together, '93 00' and the terminal sends it again (TS 102 221 v18.4 clause 14.6.6).
     */
    if (card->proactive.state != URDOS_PROACTIVE_IDLE || card->isdr.collecting) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    /*
     * The ISD-R's dispatch answers '69 85' to the functions that change profiles while a change waits for its REFRESH
     * (SGP.22 v2.7 clause 5.7.2); the same here as errorBusy, the functions being called past that dispatch.
     */
    if ((r.function == URDOS_E4E_ENABLE_PROFILE || r.function == URDOS_E4E_DISABLE_PROFILE || r.function == URDOS_E4E_DELETE_PROFILE ||
         r.function == URDOS_E4E_EUICC_MEM_RESET) &&
        change_waits(card)) {
        (void)respond(card, URDOS_E4E_ERROR_BUSY, URDOS_E4E_NO_RESPONSE, NULL, 0u);
        return URDOS_SW_OK;
    }
    switch (r.function) {
    case URDOS_E4E_LIST_PROFILES:
        /* The E4EResponse's own heads take 12 octets ('E4', resultCode, 'A1', 'A3'); more profiles than fit: undefinedError alone. */
        if (list_entries(card, entries, sizeof(entries) - 12u, &n)) {
            (void)respond(card, URDOS_E4E_SUCCESS, 3u, entries, n);
        } else {
            (void)respond(card, URDOS_E4E_UNDEFINED_ERROR, URDOS_E4E_NO_RESPONSE, NULL, 0u);
        }
        return URDOS_SW_OK;
    case URDOS_E4E_ENABLE_PROFILE:
    case URDOS_E4E_DISABLE_PROFILE:
        /* EnableProfileRequest/DisableProfileRequest { profileIdentifier [0] { iccid }, refreshFlag [1] TRUE }: the change, and its REFRESH. */
        request[0] = 0xBFu;
        request[1] = (uint8_t)((r.function == URDOS_E4E_ENABLE_PROFILE) ? 0x31u : 0x32u);
        request[2] = 0x11u;
        request[3] = 0xA0u;
        request[4] = 0x0Cu;
        request[5] = 0x5Au;
        request[6] = 0x0Au;
        memcpy(&request[7], r.iccid, URDOS_ES10_ICCID);
        request[17] = 0x81u;
        request[18] = 0x01u;
        request[19] = 0xFFu;
        result = es10c(card, request[1], request, 20u);
        break;
    case URDOS_E4E_DELETE_PROFILE:
        /* DeleteProfileRequest ::= [51] CHOICE { iccid }. No LPAe PIN is used: a pinCode is not asked for. */
        request[0] = 0xBFu;
        request[1] = 0x33u;
        request[2] = 0x0Cu;
        request[3] = 0x5Au;
        request[4] = 0x0Au;
        memcpy(&request[5], r.iccid, URDOS_ES10_ICCID);
        result = es10c(card, 0x33u, request, 15u);
        break;
    case URDOS_E4E_EUICC_MEM_RESET:
        /* The eUICC Memory Reset of clause 3.3.2 (page 135): "ES10c.eUICCMemoryReset(deleteOperationalProfiles)". */
        request[0] = 0xBFu;
        request[1] = 0x34u;
        request[2] = 0x04u;
        request[3] = 0x82u;
        request[4] = 0x02u;
        request[5] = 0x07u;
        request[6] = 0x80u;
        result = es10c(card, 0x34u, request, 7u);
        break;
    case URDOS_E4E_CANCEL_SESSION:
        /* "Cancels the pending profile download or RpmPackage execution": this LPAe has none pending. */
        return URDOS_SW_OK;
    case URDOS_E4E_CHANGE_CONFIRMATION_PIN:
        /* No LPAe PIN is used: there is none to change. */
        (void)respond(card, URDOS_E4E_ERROR_PIN, URDOS_E4E_NO_RESPONSE, NULL, 0u);
        return URDOS_SW_OK;
    default:
        /*
         * startDownload, confirmDownload, pollRpmPackage, confirmRpmPackage: the LPAe's own client
         * of the servers is not built; setRpmAllow: no switch to set. Each answered undefinedError,
         * in the response Table 56a gives the function, or alone where it gives none.
         */
        (void)respond(card, URDOS_E4E_UNDEFINED_ERROR, URDOS_E4E_NO_RESPONSE, NULL, 0u);
        return URDOS_SW_OK;
    }
    code = (result == 0xFFFFFFFFu) ? (uint8_t)URDOS_E4E_UNDEFINED_ERROR : e4e_result(r.function, result);
    /*
     * Table 56a gives these functions no response: a success is told by the change itself (the ISD-R's REFRESH of the
     * change, "UICC Reset" or "eUICC Profile State Change"); a failure by an E4EResponse with its code
     * alone, so that the UIMe can tell the End User why nothing changed.
     */
    if (code != URDOS_E4E_SUCCESS) {
        (void)respond(card, code, URDOS_E4E_NO_RESPONSE, NULL, 0u);
    }
    return URDOS_SW_OK;
}
