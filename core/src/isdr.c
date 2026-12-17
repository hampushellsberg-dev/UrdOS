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
 * UrdOS: the ISD-R as the terminal meets it (urdos/isdr.h): the answer to its selection, STORE DATA with a request in
 * blocks and a response in pieces, the gate by what the terminal declared, and the way to each function.
 */
#include <string.h>

#include "eim_config.h"
#include "internal.h"
#include "psmo.h"
#include "sd_metadata.h"
#include "urdos/cat.h"
#include "urdos/connectivity.h"
#include "urdos/der_out.h"
#include "urdos/ecasd.h"
#include "urdos/eim.h"
#include "urdos/emergency.h"
#include "urdos/es10_info.h"
#include "urdos/es10_profile.h"
#include "urdos/ipae.h"
#include "urdos/ipae_ext.h"
#include "urdos/lpae.h"
#include "urdos/enterprise.h"
#include "urdos/mep.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/osupdate.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/rat.h"
#include "urdos/rpm.h"
#include "urdos/sd_isdr.h"

static const uint8_t ISD_R[URDOS_SD_AID_LEN] = URDOS_ISD_R_AID;
static const uint8_t ECASD[URDOS_SD_AID_LEN] = URDOS_ECASD_AID;

/* STORE DATA's P1 (SGP.22 v2.7 Table 48): b8 the last block; b5 b4 = 10 BER-TLV; b1 a case 4 command; the rest clear. */
#define P1_LAST_BLOCK 0x80u
#define P1_ES10 0x11u
/* The alternative Case 3 command of EnableProfile, DisableProfile and DeleteProfile (clauses 5.7.16 to 5.7.18): b1 clear. */
#define P1_ES10_CASE3 0x10u

/* SGP.22 v2.7 clause 5.7.1, ISDRProprietaryApplicationTemplate.svn: the version this card declares, 2.7.0. */

uint8_t urdos_isdr_gate(uint32_t tag_number)
{
    static const struct {
        uint8_t number;
        uint8_t who;
    } GATE[] = {
#define X(number, who) { (uint8_t)(number), (uint8_t)(who) },
        URDOS_ISDR_GATE(X)
#undef X
    };
    size_t i;

    for (i = 0u; i < sizeof(GATE) / sizeof(GATE[0]); i++) {
        if (GATE[i].number == tag_number) {
            return GATE[i].who;
        }
    }
    return 0u;
}

bool urdos_isdr_held(uint32_t tag_number)
{
    static const uint8_t HELD[] = {
#define X(number) (uint8_t)(number),
        URDOS_ISDR_HELD(X)
#undef X
    };
    size_t i;

    for (i = 0u; i < sizeof(HELD); i++) {
        if (HELD[i] == tag_number) {
            return true;
        }
    }
    return false;
}

bool urdos_isdr_terminal_holds(const urdos_card *card)
{
    return card->isdr.session.state != (uint8_t)URDOS_RSP_IDLE && card->isdr.session.terminal;
}

uint8_t urdos_isdr_declared(const urdos_card *card)
{
    uint8_t declared = 0u;

    /* The first octet under each tag; the octets after it are RFU (SGP.22 v2.7 clause 3.4.2, SGP.32 v1.3 clause 3.8.2). */
    if (card->terminal.has_sgp22 && card->terminal.sgp22_len > 0u) {
        declared |= (uint8_t)(card->terminal.sgp22[0] & (URDOS_DEVICE_LUID | URDOS_DEVICE_LPDD | URDOS_DEVICE_LDSD));
    }
    if (card->terminal.has_sgp32 && card->terminal.sgp32_len > 0u && (card->terminal.sgp32[0] & 0x01u) != 0u) {
        declared |= URDOS_DEVICE_IPAD;
    }
    return declared;
}

void urdos_isdr_clear(urdos_card *card)
{
    card->isdr.request_len = 0u;
    card->isdr.next_block = 0u;
    card->isdr.collecting = false;
    card->isdr.case3 = false;
    card->isdr.channel = 0u;
}

/* Whether the eUICC has an enabled profile: the registry's word, for the 'E1' of the selection. */
static bool profile_enabled(const urdos_card *card)
{
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        uint8_t state = 0u;
        uint16_t room = 0u;

        if (urdos_platform_profile_info(card->platform, slot, &state, &room) && state == (uint8_t)URDOS_PROFILE_ENABLED) {
            return true;
        }
    }
    return false;
}

/*
 * The File Control Information of GlobalPlatform Card Specification v2.4 Table 11-82: '6F' with '84' the AID and 'A5'
 * with '9F65', the maximum length of a command's data field (255: the card has no extended length); no '73' and no
 * '9F6E', which are optional. The ISD-R's has, "within the FCI template after the objects defined in GlobalPlatform",
 * 'E0' (SGP.22 v2.7 clause 5.7.1: the version, and no lpaeSupport, the card having no LPAe) and 'E1' (SGP.32 v1.3
 * clause 3.8.4: ipaeSupported when the build lists the IPAe, urdos_ipae_supported; enabledProfile as the registry says).
 */
static uint16_t fci(const urdos_card *card, urdos_application application, uint8_t *out)
{
    static const uint8_t max_data[1] = { 0xFFu };
    uint8_t svn[3];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t whole;
    size_t mark;

    urdos_der_out_begin(&w, out, URDOS_RESPONSE_MAX);
    whole = urdos_der_out_mark(&w);
    if (application == URDOS_APPLICATION_ISD_R) {
        /* euiccConfiguration: ipaeSupported(0), enabledProfile(1), a BIT STRING with named bits written without trailing zero bits. */
        uint32_t configuration = (urdos_ipae_supported(card) ? 1u : 0u) | (profile_enabled(card) ? 2u : 0u);

        mark = urdos_der_out_mark(&w);
        urdos_der_out_bits_mask(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), configuration);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 1u), mark);
        mark = urdos_der_out_mark(&w);
        /* lpaeSupport after the version (SGP.22 v2.7 clause 5.7.1; core/src/lpae.c writes nothing without an LPAe option). */
        urdos_lpae_support_encode(&w, card);
        /* svn (SGP.22 v2.7 clause 5.7.1): the version the card declares (urdos_rsp_declared_svn). */
        (void)urdos_rsp_declared_svn(false, svn, NULL);
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u), svn, sizeof(svn));
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 0u), mark);
    }
    mark = urdos_der_out_mark(&w);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x65u), max_data, sizeof(max_data));
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 5u), mark);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), (application == URDOS_APPLICATION_ISD_R) ? ISD_R : ECASD, URDOS_SD_AID_LEN);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, 15u), whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    /* Written from the buffer's end: brought to its beginning, where a response lies. */
    memmove(out, data, len);
    return (uint16_t)len;
}

/*
 * A name of the command, whole or cut at its right end (as an ADF's may be, TS 102 221 v18.4 clause 8.5.1.2), against a
 * domain's AID. Cut no shorter than the registered identifier, the five octets every AID begins with: a shorter name
 * is the beginning of every application's of the same provider class, the USIM's among them, and names no domain.
 */
#define NAME_MIN 5u

static bool names(const urdos_command *cmd, const uint8_t aid[URDOS_SD_AID_LEN])
{
    return cmd->data_len >= NAME_MIN && cmd->data_len <= URDOS_SD_AID_LEN && memcmp(aid, cmd->data, cmd->data_len) == 0;
}

urdos_sw urdos_isdr_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *domain)
{
    urdos_application found = URDOS_APPLICATION_NONE;

    *domain = false;
    /* A card that is a file system alone is no eUICC: it has no security domain of these names. */
    if (card->platform == NULL || (!names(cmd, ISD_R) && !names(cmd, ECASD))) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    *domain = true;
    /* GP CIC v2.1 clause 5.12.2.2 (page 71): [next occurrence] with no [first or only occurrence] since the card reset. */
    if (cmd->p2 != 0x00u && !card->gp_first_selected) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p2 == 0x00u) {
        /* The first or only occurrence (GlobalPlatform Card Specification v2.4 clause 11.9.2.2). */
        found = names(cmd, ISD_R) ? URDOS_APPLICATION_ISD_R : URDOS_APPLICATION_ECASD;
    } else if (card->sel.application == URDOS_APPLICATION_ISD_R && names(cmd, ECASD)) {
        /* The next occurrence, counted from the application that is selected: the ECASD stands behind the ISD-R. */
        found = URDOS_APPLICATION_ECASD;
    }
    if (found == URDOS_APPLICATION_NONE) {
        /* Table 11-84: "Selected Application / file not found". The selection stays as it was. */
        return URDOS_SW_FILE_NOT_FOUND;
    }
    resp->len = fci(card, found, resp->buf);
    if (resp->len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* A request that was being put together for the application selected before on this channel is not this one's. */
    if (card->isdr.collecting && card->isdr.channel == card->channel) {
        urdos_isdr_clear(card);
    }
    card->sel.application = (uint8_t)found;
    /*
     * The ISD-R of an image with its key sets has its record on the platform's file system, the domain
     * its secure channel opens (urdos/sd_isdr.h): its index in `domain`, `domain_platform` set. Without
     * a record, and for the ECASD, neither (the selection's `domain` is a domain's only with one).
     */
    card->sel.domain = 0u;
    card->sel.domain_platform = false;
    if (found == URDOS_APPLICATION_ISD_R && urdos_sd_isdr_find(&card->platform->fs, &card->sel.domain)) {
        card->sel.domain_platform = true;
    }
    /* Row A322: so has the ECASD of an image with the EUM key set (urdos/ecasd.h); without it, neither, as before. */
    if (found == URDOS_APPLICATION_ECASD && urdos_ecasd_find(&card->platform->fs, &card->sel.domain)) {
        card->sel.domain_platform = true;
    }
    card->ecasd.collecting = false;
    /* GPCS v2.4 clause 10.2.3: another application selected on the channel ends the session there. */
    urdos_domain_session_end(card, card->channel);
    return URDOS_SW_OK;
}

/* ---- the functions ---- */

/*
 * A function gets the request whole and a writer on the card's response buffer; it answers a status word, and with
 * '90 00' what the writer holds is the response. The request's buffer is the function's to use once it has read what
 * the request says: the card's items are read into it (a certificate is up to 1,024 octets, and the card's stack is
 * not the place for two).
 */
typedef urdos_sw es10_function(urdos_card *card, size_t request_len, urdos_der_out *out);

/* What a decoder said, as the status word SGP.22 v2.7 clause 5.7.2 has for it; 0 for a request that is fine. */
static urdos_sw refused(urdos_es10_status status)
{
    return (status == URDOS_ES10_FINE) ? (urdos_sw)0u : URDOS_SW_INCORRECT_DATA;
}

/* The functions that are built, by the number of their tag (below). */
static es10_function *built(uint32_t tag_number);

/*
 * Whether the terminal speaks SGP.22 v3.1 to the card: the card declares v2.7 to
 * every peer and takes what v3.1 brings once the peer has shown in its
 * AuthenticateServerRequest that it is a version 3 server (urdos_rsp_peer_v3); before
 * that, and for a v2.7 peer or SGP.32 v1.3's IPA, the v3.1 rules below stay asleep.
 */
bool urdos_isdr_v3_peer(const urdos_card *card)
{
    /* A peer that has shown in this session it is a version 3 server. */
    return card != NULL && urdos_rsp_peer_v3(&card->isdr.session);
}
static bool state_change_ongoing(const urdos_card *card);

/* GetEID, SGP.22 v2.7 clause 5.7.20 and SGP.32 v1.3 clause 5.9.19. */
static urdos_sw get_eid(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_status status = urdos_es10_eid_request(card->isdr.request, request_len);
    uint8_t eid[URDOS_ES10_OCTET16];
    size_t len = 0u;

    if (status == URDOS_ES10_TAG_LIST) {
        /* A tag list of the right shape that does not ask for the EID: "an error status word", which the clause does not name; the data asked for is not one the card has. */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    /* An eUICC without its EID was not made whole: nothing the terminal sent is at fault. */
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &len) || len != sizeof(eid) ||
        !urdos_es10_eid_response(out, eid)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return URDOS_SW_OK;
}

/* GetEuiccConfiguredAddresses, SGP.22 v2.7 clause 5.7.3 and SGP.32 v1.3 clause 5.8.1. */
static urdos_sw get_configured_addresses(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_status status = urdos_es10_configured_addresses_request(card->isdr.request, request_len);
    urdos_es10_configured_addresses addresses;
    size_t len = 0u;

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    memset(&addresses, 0, sizeof(addresses));
    /*
     * The default SM-DP+ address is there when one was set. The Root SM-DS address is the one the card was made with
     * (URDOS_PLATFORM_ROOT_DS_ADDRESS; SGP.22 v2.7 clause 2.4.9: "Provide the address of the Root SM-DS"); the type has
     * the member always, so a card made without one answers it empty. Each is read into its own half of the buffer.
     */
    addresses.has_default_dp_address =
        urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, card->isdr.request, URDOS_ISDR_REQUEST_MAX / 2u, &len);
    addresses.default_dp_address.data = card->isdr.request;
    addresses.default_dp_address.length = len;
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, card->isdr.request + URDOS_ISDR_REQUEST_MAX / 2u,
                            URDOS_ISDR_REQUEST_MAX / 2u, &len)) {
        len = 0u;
    }
    addresses.root_ds_address.data = card->isdr.request + URDOS_ISDR_REQUEST_MAX / 2u;
    addresses.root_ds_address.length = len;
    return urdos_es10_configured_addresses_response(out, &addresses) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* SetDefaultDpAddress in both forms: 'BF3F' of SGP.22 v2.7 clause 5.7.4 and 'BF65' of SGP.32 v1.3 clause 5.9.25. */
static urdos_sw set_default_dp_address(urdos_card *card, size_t request_len, urdos_der_out *out, urdos_es10_form form)
{
    urdos_es10_octets address;
    urdos_es10_status status = urdos_es10_set_default_dp_address_request(card->isdr.request, request_len, form, &address);
    urdos_es10_set_default_dp_address_result result = URDOS_ES10_SET_DEFAULT_DP_ADDRESS_OK;

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    /*
     * SGP.32 v1.3 clause 5.9.25: "ES10b.SetDefaulDpAddress SHALL only be used if immediate enable is not configured. In
     * case it is configured ... reject the command with error code undefinedError" (core/src/psmo.c keeps the setting).
     */
    if (form == URDOS_ES10_SGP32 && urdos_psmo_immediate_configured(card->platform)) {
        result = URDOS_ES10_SET_DEFAULT_DP_ADDRESS_UNDEFINED_ERROR;
    /* An address of no octets removes the one the card has; one longer than the card keeps is no failure of the transport. */
    } else if (address.length > 255u || urdos_platform_put(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, address.data, address.length) != URDOS_PLATFORM_OK || !urdos_platform_reset_given_up(card->platform)) {
        result = URDOS_ES10_SET_DEFAULT_DP_ADDRESS_UNDEFINED_ERROR;
    }
    return urdos_es10_set_default_dp_address_response(out, form, result) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

static urdos_sw set_default_dp_address_sgp22(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return set_default_dp_address(card, request_len, out, URDOS_ES10_SGP22);
}

static urdos_sw set_default_dp_address_sgp32(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return set_default_dp_address(card, request_len, out, URDOS_ES10_SGP32);
}

/* The CI keys the card holds, as records of the platform's item; `ids` gets each one's subject key identifier. */
static size_t ci_keys(const urdos_card *card, uint8_t *records, size_t cap, urdos_es10_octets *ids, size_t most)
{
    size_t len = 0u;
    size_t count;
    size_t i;

    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, records, cap, &len) || len % URDOS_PLATFORM_CI_RECORD != 0u) {
        return 0u;
    }
    count = len / URDOS_PLATFORM_CI_RECORD;
    if (count > most) {
        count = most;
    }
    for (i = 0u; i < count; i++) {
        const uint8_t *record = &records[i * URDOS_PLATFORM_CI_RECORD];

        ids[i].data = &record[2];
        ids[i].length = (record[1] <= 20u) ? record[1] : 20u;
    }
    return count;
}

/* The most CI keys the card names in an answer: the item holds four. */
#define CI_KEYS_MAX 4u
/* Where EUICCInfo2's scratch holds the SAS accreditation number: behind the CI keys' records. */
#define SAS_AT (CI_KEYS_MAX * URDOS_PLATFORM_CI_RECORD)

/* GetEUICCInfo1, SGP.22 v2.7 clause 5.7.8 and SGP.32 v1.3 clause 5.9.2: the version, and the CI keys for verification and for signing, which are the same list on this card. */
static urdos_sw get_euicc_info1(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_status status = urdos_es10_euicc_info1_request(card->isdr.request, request_len);
    urdos_es10_octets ids[CI_KEYS_MAX];
    urdos_es10_euicc_info1 info;
    size_t count;

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    count = ci_keys(card, card->isdr.request, URDOS_ISDR_REQUEST_MAX, ids, CI_KEYS_MAX);
    if (count == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memset(&info, 0, sizeof(info));
    /* lowestSvn, the place SGP.22 v2.7 calls svn: the version the card declares (urdos_rsp_declared_svn); no highestSvn in SGP.32 v1.3 clause 5.9.2. */
    (void)urdos_rsp_declared_svn(false, info.svn, NULL);
    info.ci_pkid_verification = ids;
    info.ci_pkid_verification_count = count;
    info.ci_pkid_signing = ids;
    info.ci_pkid_signing_count = count;
    return urdos_es10_euicc_info1_response(out, &info) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/*
 * What EUICCInfo2 says of this card, each value with where it comes from (SGP.22 v2.7 clause 5.7.8; SGP.32 v1.3
 * clause 5.9.2 for the two members it makes mandatory):
 *
 * - profileVersion: the highest version 2.x of the profile package format the interpreter takes, 2.3.1; and under
 *   additionalEuiccProfilePackageVersions the version 3.x it takes, 3.4.1 ("SHALL be present only when the eUICC
 *   supports additional versions ... with the major version higher").
 * - svn 2.7.0; euiccFirmwareVer the project's version (meson.build).
 * - extCardResource (TS 102 226 v19 clause 8.2.1.7.2): '81' the number of installed applications, which "SHALL be set
 *   to '00'"; '82' the free non-volatile memory, the pages that can still be promised; '83' the free volatile memory,
 *   none that an application could have.
 * - ts102241Version [6]: absent from an eUICC without that applet platform (page 206): written exactly when
 *   uiccCapability's bit 14 is (TCA v3.4.1 clause 8.2.2), as TS 102 241 v18.1, the version the uicc.*
 *   packages of the card follow.
 * - globalplatformVersion [7]: "SHALL be present if the supported version differs from the one required in this
 *   specification" (page 206): the card's security domains follow GlobalPlatform Card Specification v2.4
 *   (URDOS_ISDR_GP_VERSION), SGP.22 v2.7 names v2.3 ([8], page 19), so it is present.
 * - uiccCapability: the build's switches (urdos_saip_capability_built), less those held (capability_declared).
 * - rspCapability: urdos_isdr_rsp_capability, each bit with its function.
 * - treProperties [13]: isDiscrete ("MAY be present for a Discrete eUICC", page 207); the card is no Integrated eUICC
 *  , so neither isIntegrated nor usesRemoteMemory, and no treProductReference [14] ("SHALL be
 *   present for an Integrated eUICC"). certificationDataObject [12] "SHALL be present if a DLOA has been granted to the
 *   eUICC platform": none has been, so it is absent. euiccCategory [11]: no clause defines its values beyond their
 *   names, and SGP.22 v3.1 clause 5.7.8 marks the member Deprecated; it is not sent.
 * - forbiddenProfilePolicyRules: each PPR "'forbidden' when there is no PPAR related to this PPR" in the card's RAT, and
 *   PPR1 "if an Operational Profile is currently installed on the eUICC" (urdos_isdr_forbidden_pprs).
 * - ppVersion 255.255.255, which "indicates a Field-Test eUICC"; the SAS accreditation number the card was made with,
 *   empty without one (URDOS_PLATFORM_SAS_NUMBER).
 * - ipaMode, the active IPA, and iotSpecificInfo with iotVersion 1.3.0, "mandatory within SGP.32"; with it
 *   fallbackSupported and fallbackAllowedUpdateSupported, which "SHALL be present" once "the eUICC supports the
 *   Fallback Mechanism" (SGP.32 v1.3 clause 5.9.2, page 127): ExecuteFallbackMechanism and ReturnFromFallback
 *   (core/src/psmo.c, clauses 5.9.20 and 5.9.21) and fallbackAllowed updated by ES6 UpdateMetadata
 *   (core/src/sd_metadata.c, clause 5.4.2) are built; ecallSupported, the Emergency Mechanism being built (clauses 4.4,
 *   5.9.22 and 5.9.23, core/src/emergency.c).
 * Not sent: what the clause says the eUICC SHALL NOT include (lpaMode's place is ipaMode's in SGP.32, the V3 list,
 * additionalEuiccInfo, highestSvn), and the optional members the card has nothing for.
 */
static const uint8_t PROFILE_VERSION[3] = { 2u, 3u, 1u };
static const uint8_t PROFILE_VERSION_3[3] = { 3u, 4u, 1u };
static const uint8_t FIRMWARE_VERSION[3] = { URDOS_FIRMWARE_VERSION };
static const uint8_t PP_VERSION[3] = { 255u, 255u, 255u };
static const uint8_t IOT_VERSION[3] = { 1u, 3u, 0u };
/* TS 102 241 v18.1 as a VersionType, the version the card's uicc.* API follows. */
static const uint8_t TS102241_VERSION[3] = { 18u, 1u, 0u };
static const uint8_t GP_VERSION[3] = URDOS_ISDR_GP_VERSION;
/* The bits of UICCCapability the format has (urdos/saip_schema.h): 40. */
#define CAPABILITY_BITS 40u
/*
 * The capabilities the card has that the recorded download's card did not declare
 * (tests/data/download/load.log, tests/test_download_replay.py: its AuthenticateServerResponse carries this
 * EUICCInfo2 octet for octet): the EAP client (bit 13), the IoT Minimal Profile (31), the SSIM with EAP-AKA'
 * (38), mbmsAuthen-usim (12), dfLinkSupport (20, DF links of a profile package). They are built and installed
 * either way; their declaration in uiccCapability is the build option euiccinfo2_uicc_capability_bits
 * (meson_options.txt; on by default, off in the replay's build, which answers as the recorded card did). An
 * SM-DP+ that reads a capability as absent sends no package that needs it.
 */
#ifndef URDOS_EUICCINFO2_UICC_CAPABILITY_BITS
#define URDOS_EUICCINFO2_UICC_CAPABILITY_BITS 1
#endif
/*
 * As above, what EUICCInfo2 can declare beyond the recorded download's card, behind the build
 * option euiccinfo2_more_claims (meson_options.txt; on by default): in uiccCapability the GBA
 * for the USIM and the ISIM (bits 10, 11), EF eAKA (30), SUCI NSWO (32) and the NID
 * (33); globalplatformVersion, ts102241Version, the rspCapability of urdos_isdr_rsp_capability,
 * treProperties, fallbackSupported and fallbackAllowedUpdateSupported, and ecallSupported.
 * The functions are built and answer either way; only the declaration follows the option.
 */
#ifndef URDOS_EUICCINFO2_MORE_CLAIMS
#define URDOS_EUICCINFO2_MORE_CLAIMS 1
#endif
static bool capability_declared(uint32_t bit)
{
    if (!URDOS_EUICCINFO2_UICC_CAPABILITY_BITS && (bit == 12u || bit == 13u || bit == 20u || bit == 31u || bit == 38u)) {
        return false;
    }
    if (!URDOS_EUICCINFO2_MORE_CLAIMS && (bit == 10u || bit == 11u || bit == 30u || bit == 32u || bit == 33u)) {
        return false;
    }
    return urdos_saip_capability_built(bit);
}

enum {
#define CAPABILITY_ENUM(name, bit) CAPABILITY_##name = (bit),
    URDOS_SAIP_CAPABILITY_TABLE(CAPABILITY_ENUM)
#undef CAPABILITY_ENUM
    CAPABILITY_END
};

/* treProperties: isDiscrete(0) alone. */
static const uint8_t TRE_DISCRETE[1] = { 0x80u };

static bool slot_free(const urdos_card *card)
{
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        uint8_t state = 0u;
        uint16_t room = 0u;

        if (!urdos_platform_profile_info(card->platform, slot, &state, &room)) {
            return true;
        }
    }
    return false;
}

/*
 * RspCapability as the card claims it (SGP.22 v2.7 clause 5.7.8, pages 206 and 207: each bit "SHALL be set to '1' to
 * indicate that the eUICC supports" its feature, "Otherwise it SHALL be set to '0'"), bit by bit:
 *
 * - additionalProfile: the registry has a free slot ("at least one more Profile can be installed").
 * - crlSupport: LoadCRL ('BF35') is a function of the card and the terminal is an LPAd of SGP.22 alone: "the revocation
 *   management is not supported by the eUICC" of SGP.32 (SGP.32 v1.3 clause 2.7.2), so an IPA is never told it.
 * - rpmSupport: "reserved for future use and SHALL be set to '0'" in this type (page 207). RPM (core/src/rpm.c) is
 *   claimed in the euiccRspCapability of SGP.22 v3.1 alone, to a peer of that version (urdos_rpm_supported).
 * - testProfileSupport: Test Profiles are built: the network keys checked at installation (clause 2.4.5.3,
 *   core/src/rsp_session.c), the rules of EnableProfile and DisableProfile for them (clauses 5.7.16 and 5.7.17), their
 *   deletion by eUICCMemoryReset apart from pre-installed ones (clause 5.7.19; SGP.32 v1.3 clause 5.9.5).
 * - deviceInfoExtensibilitySupport: DeviceInfo and DeviceCapabilities of AuthenticateServer are read with what stands
 *   behind their last member passed over (core/src/es10_rsp.c, clause 2.4a's EXTENSIBILITY IMPLIED).
 * - serviceSpecificDataSupport: serviceSpecificDataStoredInEuicc "SHALL store ... if present" and
 *   serviceSpecificDataNotStoredInEuicc "SHALL not store" (clause 5.5.3): the first kept with the metadata
 *   (core/src/metadata.c), listed by GetProfilesInfo, replaced by ES6 UpdateMetadata; the second read and dropped.
 * - osUpdateSupport: "if and only if the eUICC supports the eUICC OS Update capability":
 *   a card whose port gave it a firmware region (urdos_osu_supported, row A92).
 * - iotSpecificMetadataSupport: "SHALL be set to '0'" (SGP.32 v1.3 clause 5.9.2, page 127).
 * - mslCheckSupport and rspServerTestProfileAllowlistCheckSupport: their checks run
 *   in the installation, which is another agent's; claimed once URDOS_ISDR_MSL_CHECK
 *   and URDOS_ISDR_TEST_ALLOWLIST_CHECK are set with the checks wired.
 */
#ifndef URDOS_ISDR_MSL_CHECK
#define URDOS_ISDR_MSL_CHECK 0
#endif
#ifndef URDOS_ISDR_TEST_ALLOWLIST_CHECK
#define URDOS_ISDR_TEST_ALLOWLIST_CHECK 0
#endif

uint32_t urdos_isdr_rsp_capability(const urdos_card *card)
{
    uint8_t declared = urdos_isdr_declared(card);
    uint32_t claimed = (1u << URDOS_ES10_RSP_TEST_PROFILE_SUPPORT) | (1u << URDOS_ES10_RSP_DEVICE_INFO_EXTENSIBILITY_SUPPORT) |
                       (1u << URDOS_ES10_RSP_SERVICE_SPECIFIC_DATA_SUPPORT);

    if (slot_free(card)) {
        claimed |= 1u << URDOS_ES10_RSP_ADDITIONAL_PROFILE;
    }
    if (built(0x35u) != NULL && (declared & URDOS_DEVICE_LPDD) != 0u && (declared & URDOS_DEVICE_IPAD) == 0u && !urdos_ipae_active(card)) {
        claimed |= 1u << URDOS_ES10_RSP_CRL_SUPPORT;
    }
    if (urdos_osu_supported(card)) {
        claimed |= 1u << URDOS_ES10_RSP_OS_UPDATE_SUPPORT;
    }
    if (URDOS_ISDR_MSL_CHECK != 0) {
        claimed |= 1u << URDOS_ES10_RSP_MSL_CHECK_SUPPORT;
    }
    if (URDOS_ISDR_TEST_ALLOWLIST_CHECK != 0) {
        claimed |= 1u << URDOS_ES10_RSP_RSP_SERVER_TEST_PROFILE_ALLOWLIST_CHECK_SUPPORT;
    }
    return claimed;
}

/* GetEUICCInfo2, SGP.22 v2.7 clause 5.7.8 and SGP.32 v1.3 clause 5.9.2, in the form of SGP.32: the card is an IoT eUICC. */
static urdos_sw get_euicc_info2(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_status status = urdos_es10_euicc_info2_request(card->isdr.request, request_len);

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    return urdos_isdr_euicc_info2(card, card->isdr.request, URDOS_ISDR_REQUEST_MAX,
                                  urdos_isdr_forbidden_pprs(card, card->isdr.request, URDOS_ISDR_REQUEST_MAX), true, out)
               ? URDOS_SW_OK
               : URDOS_SW_TECHNICAL_PROBLEM;
}

bool urdos_isdr_operational_installed(const urdos_card *card, uint16_t except)
{
    urdos_profile_about about;
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (slot != except && urdos_platform_profile_about(card->platform, slot, &about) && about.described &&
            about.profile_class == URDOS_ES10_CLASS_OPERATIONAL) {
            return true;
        }
    }
    return false;
}

uint32_t urdos_isdr_forbidden_pprs(const urdos_card *card, uint8_t *buffer, size_t cap)
{
    size_t len = 0u;
    uint32_t forbidden = urdos_rat_load(card->platform, buffer, cap, &len) ? urdos_rat_without_rule(buffer, len)
                                                                           : ((1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2));

    /* "In addition, PPR1 is 'forbidden' if an Operational Profile is currently installed on the eUICC" (clause 5.7.8). */
    if (urdos_isdr_operational_installed(card, URDOS_PROFILE_SLOT_NONE)) {
        forbidden |= 1u << URDOS_ES10_PPR1;
    }
    return forbidden;
}

bool urdos_isdr_euicc_info2(urdos_card *card, uint8_t *scratch, size_t scratch_len, uint32_t forbidden_pprs, bool extensions, urdos_der_out *out)
{
    /* PprIds (SGP.22 v2.7 clause 2.8.1.1): pprUpdateControl(0), ppr1(1), ppr2(2), bit n the top bit downward. */
    uint8_t forbidden[1] = { (uint8_t)((((forbidden_pprs >> URDOS_ES10_PPR1) & 1u) << 6) | (((forbidden_pprs >> URDOS_ES10_PPR2) & 1u) << 5)) };
    urdos_es10_octets ids[CI_KEYS_MAX];
    urdos_es10_euicc_info2 info;
    uint8_t capability[(CAPABILITY_BITS + 7u) / 8u];
    uint8_t rsp_octets[(URDOS_ES10_RSP_CAPABILITY_BITS + 7u) / 8u];
    uint32_t rsp;
    /* The running image's OS version, from the boot code's record. */
    uint8_t running[URDOS_OSU_VERSION_LEN];
    uint8_t resource[3u + 6u + 6u];
    uint32_t free_octets;
    size_t count;
    uint32_t bit;

    count = ci_keys(card, scratch, scratch_len, ids, CI_KEYS_MAX);
    if (count == 0u) {
        return false;
    }
    memset(&info, 0, sizeof(info));
    memcpy(info.profile_version, PROFILE_VERSION, sizeof(info.profile_version));
    /* lowestSvn, the place SGP.22 v2.7 calls svn: the version the card declares (urdos_rsp_declared_svn); no highestSvn in SGP.32 v1.3 clause 5.9.2. */
    (void)urdos_rsp_declared_svn(false, info.svn, NULL);
    memcpy(info.firmware_version, FIRMWARE_VERSION, sizeof(info.firmware_version));
    /*
     * With a firmware region, euiccFirmwareVer is the running image's OS version from the boot code's record
     * (SGP.22 v2.7 clause 2.4.13: the update "MAY affect information contained within ... euiccInfo2").
     */
    if (urdos_osu_running_version(card, running)) {
        memcpy(info.firmware_version, running, sizeof(info.firmware_version));
    }
    free_octets = (uint32_t)urdos_platform_room_pages(card->platform) * card->platform->unit;
    resource[0] = 0x81u;
    resource[1] = 0x01u;
    resource[2] = 0x00u;
    resource[3] = 0x82u;
    resource[4] = 0x04u;
    resource[5] = (uint8_t)(free_octets >> 24);
    resource[6] = (uint8_t)(free_octets >> 16);
    resource[7] = (uint8_t)(free_octets >> 8);
    resource[8] = (uint8_t)free_octets;
    resource[9] = 0x83u;
    resource[10] = 0x04u;
    memset(&resource[11], 0, 4u);
    info.ext_card_resource.data = resource;
    info.ext_card_resource.length = sizeof(resource);
    memset(capability, 0, sizeof(capability));
    for (bit = 0u; bit < CAPABILITY_BITS; bit++) {
        if (capability_declared(bit)) {
            capability[bit / 8u] = (uint8_t)(capability[bit / 8u] | (0x80u >> (bit % 8u)));
        }
    }
    info.uicc_capability.octets = capability;
    info.uicc_capability.count = CAPABILITY_BITS;
    /* The further claims behind euiccinfo2_more_claims (capability_declared); without it the recorded card's, additionalProfile alone. */
    rsp = slot_free(card) ? (1u << URDOS_ES10_RSP_ADDITIONAL_PROFILE) : 0u;
    /* osUpdateSupport is no answer of the recorded card's (no port gives urdos-host a firmware region): not held. */
    if (urdos_osu_supported(card)) {
        rsp |= 1u << URDOS_ES10_RSP_OS_UPDATE_SUPPORT;
    }
    if (URDOS_EUICCINFO2_MORE_CLAIMS) {
        if (urdos_saip_capability_built(CAPABILITY_APPLET_RT)) {
            info.has_ts102241_version = true;
            memcpy(info.ts102241_version, TS102241_VERSION, sizeof(info.ts102241_version));
        }
        info.has_globalplatform_version = true;
        memcpy(info.globalplatform_version, GP_VERSION, sizeof(info.globalplatform_version));
        rsp = urdos_isdr_rsp_capability(card);
    }
    memset(rsp_octets, 0, sizeof(rsp_octets));
    for (bit = 0u; bit < URDOS_ES10_RSP_CAPABILITY_BITS; bit++) {
        if ((rsp & (1u << bit)) != 0u) {
            rsp_octets[bit / 8u] = (uint8_t)(rsp_octets[bit / 8u] | (0x80u >> (bit % 8u)));
        }
    }
    info.rsp_capability.octets = rsp_octets;
    info.rsp_capability.count = URDOS_ES10_RSP_CAPABILITY_BITS;
    if (URDOS_EUICCINFO2_MORE_CLAIMS) {
        info.has_tre_properties = true;
        info.tre_properties.octets = TRE_DISCRETE;
        info.tre_properties.count = URDOS_ES10_TRE_END;
    }
    info.ci_pkid_verification = ids;
    info.ci_pkid_verification_count = count;
    info.ci_pkid_signing = ids;
    info.ci_pkid_signing_count = count;
    info.has_forbidden_pprs = true;
    info.forbidden_pprs.octets = forbidden;
    info.forbidden_pprs.count = 8u;
    memcpy(info.pp_version, PP_VERSION, sizeof(info.pp_version));
    /*
     * The EUM's SAS accreditation number the card was made with (URDOS_PLATFORM_SAS_NUMBER), read behind the
     * CI keys' records in the scratch; none, or one that is no UTF8String (SIZE(0..64)), is answered empty.
     */
    info.sas_accreditation_number.data = FIRMWARE_VERSION;
    info.sas_accreditation_number.length = 0u;
    if (scratch_len >= SAS_AT + URDOS_PLATFORM_SAS_OCTETS) {
        size_t sas_len = 0u;
        size_t characters = 0u;

        if (urdos_platform_get(card->platform, URDOS_PLATFORM_SAS_NUMBER, &scratch[SAS_AT], URDOS_PLATFORM_SAS_OCTETS, &sas_len) &&
            urdos_utf8(&scratch[SAS_AT], sas_len, &characters) && characters <= 64u) {
            info.sas_accreditation_number.data = &scratch[SAS_AT];
            info.sas_accreditation_number.length = sas_len;
        }
    }
    if (urdos_saip_major_taken(3u)) {
        info.has_additional_profile_versions = true;
        info.additional_profile_versions = PROFILE_VERSION_3;
        info.additional_profile_versions_count = 1u;
    }
    /* SGP.32 v1.3 clause 5.9.2: ipaMode, the "active IPA". */
    info.has_ipa_mode = true;
    info.ipa_mode = urdos_ipae_active(card) ? (uint32_t)URDOS_ES10_IPA_MODE_IPAE : (uint32_t)URDOS_ES10_IPA_MODE_IPAD;
    info.has_iot_specific_info = true;
    info.iot_versions = IOT_VERSION;
    info.iot_versions_count = 1u;
    /*
     * Behind euiccinfo2_more_claims (capability_declared), as the members above. fallbackSupported
     * and fallbackAllowedUpdateSupported in every build with the IPAe as well, the IPAe running
     * the Fallback Mechanism itself; the card without it keeps the recorded download's EUICCInfo2.
     */
    info.fallback_supported = URDOS_EUICCINFO2_MORE_CLAIMS || urdos_ipae_supported(card);
    info.fallback_allowed_update_supported = info.fallback_supported;
    /*
     * ecallSupported, "if present, eUICC supports the Emergency Mechanism" (SGP.32 v1.3 clause 5.9.2, the module's comment;
     * the clause's text: "If the flag is set, the eUICC SHALL support the Emergency Mechanism"): the
     * mechanism is built for every card with an ISD-R (core/src/emergency.c urdos_emergency_supported:
     * EnableEmergencyProfile 'BF5B' and DisableEmergencyProfile 'BF5C' of clauses 5.9.22 and 5.9.23,
     * the one profile with ecallIndication of clause 4.4; tests/test_emergency.c). Behind
     * euiccinfo2_more_claims as the members above; without it the recorded download's card's, absent.
     */
    info.ecall_supported = URDOS_EUICCINFO2_MORE_CLAIMS && urdos_emergency_supported(card);
    /*
     * What the card has of asn1/urdos-sgp32-extensions.asn, an extension of UrdOS's own. A card without the IPAe has none
     * of it, and its EUICCInfo2 is the one it had before the module (the recorded download, tests/test_download_replay.py).
     */
    info.has_urdos_extensions = extensions && urdos_ipae_supported(card);
    info.urdos_version = URDOS_EXT_MODULE_VERSION;
    info.urdos_operations = urdos_ext_operations(card);
    info.urdos_poll_now = urdos_ipae_supported(card);
    return urdos_es10_euicc_info2_response(out, URDOS_ES10_SGP32, &info);
}

/*
 * GetCerts, SGP.32 v1.3 clause 5.9.10: CERT.EUM.ECDSA and CERT.EUICC.ECDSA of the CI the request names by its key
 * identifier, or of the card's first CI when it names none. A key identifier the card does not hold is the function's
 * own error.
 */
static urdos_sw get_certs(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t *scratch = card->isdr.request;
    urdos_es10_certs request;
    urdos_es10_status status = urdos_es10_certs_request(scratch, request_len, &request);
    urdos_es10_octets ids[CI_KEYS_MAX];
    urdos_es10_octets eum;
    urdos_es10_octets euicc;
    uint8_t wanted[20];
    size_t wanted_len = 0u;
    uint8_t curve = 0u;
    size_t count;
    size_t len = 0u;
    size_t i;

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    if (request.has_ci_pkid) {
        if (request.ci_pkid.length > sizeof(wanted)) {
            return urdos_es10_certs_error_response(out, URDOS_ES10_CERTS_INVALID_CI_PKID) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
        }
        wanted_len = request.ci_pkid.length;
        memcpy(wanted, request.ci_pkid.data, wanted_len);
    }
    /* From here the request's octets are not needed: its buffer takes the CI records, then the two certificates. */
    count = ci_keys(card, scratch, URDOS_ISDR_REQUEST_MAX, ids, CI_KEYS_MAX);
    for (i = 0u; i < count && curve == 0u; i++) {
        if (!request.has_ci_pkid || (ids[i].length == wanted_len && memcmp(ids[i].data, wanted, wanted_len) == 0)) {
            curve = scratch[i * URDOS_PLATFORM_CI_RECORD];
        }
    }
    if (count == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (curve != 1u && curve != 2u) {
        return urdos_es10_certs_error_response(out, URDOS_ES10_CERTS_INVALID_CI_PKID) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_platform_get(card->platform, (curve == 1u) ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUM_BRP, scratch,
                            URDOS_ISDR_REQUEST_MAX, &len)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    eum.data = scratch;
    eum.length = len;
    if (!urdos_platform_get(card->platform, (curve == 1u) ? URDOS_PLATFORM_CERT_EUICC_NIST : URDOS_PLATFORM_CERT_EUICC_BRP, &scratch[eum.length],
                            URDOS_ISDR_REQUEST_MAX - eum.length, &len)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    euicc.data = &scratch[eum.length];
    euicc.length = len;
    return urdos_es10_certs_response(out, eum, euicc) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/*
 * GetProfilesInfo, SGP.22 v2.7 clause 5.7.15 and SGP.32 v1.3 clause 5.9.14: a ProfileInfo for each profile the search
 * criterion names (every one, or the one of an ISD-P AID or an ICCID, or those of a class), with the members the tag
 * list asks for of those the card has. A profile that is being installed is none yet, and the default file system is
 * no profile. What the registry has of a profile today: its ISD-P AID, its ICCID, its state, its class, its rules.
 */
static urdos_sw get_profiles_info(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_profiles_request request;
    urdos_es10_status status =
        urdos_es10_profiles_decode_peer(card->isdr.request, request_len, urdos_es10_members_default, urdos_isdr_v3_peer(card), &request);
    uint8_t wanted[URDOS_PROFILE_AID_LEN];
    /* An EnterpriseConfiguration read back; its own buffer, since the work buffer may hold a package's segment. */
    uint8_t enterprise[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise e;
    size_t mark;
    uint16_t slot;

    if (status == URDOS_ES10_RESULT) {
        urdos_es10_profiles_error(out, request.result);
        return URDOS_SW_OK;
    }
    if (status != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "and the Profile state is requested, the eUICC SHALL terminate the command with the status word '69 85'" (clause
     * 5.7.15): a request with no tag list asks for the state too (the default set, urdos_es10_members_default).
     */
    if ((request.members & URDOS_ES10_HAS_STATE) != 0u && state_change_ongoing(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* The identifier is in the request's octets, which the registry's reads do not touch; kept apart all the same. */
    if (request.id_len > sizeof(wanted)) {
        request.id_len = 0u;
        request.by = URDOS_ES10_BY_CLASS;
        request.profile_class = URDOS_ES10_CLASS_NO_PROFILE;
    } else if (request.id_len > 0u) {
        memcpy(wanted, request.id, request.id_len);
    }
    mark = urdos_der_out_mark(out);
    /* Each is written before those written so far: from the last slot to the first, the list is in the slots' order. */
    for (slot = card->platform->shape.slots; slot > 0u; slot--) {
        urdos_profile_about about;
        urdos_es10_profile profile;

        if (!urdos_platform_profile_about(card->platform, (uint16_t)(slot - 1u), &about) ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if ((request.by == URDOS_ES10_BY_AID && (request.id_len != URDOS_PROFILE_AID_LEN || memcmp(wanted, about.aid, URDOS_PROFILE_AID_LEN) != 0)) ||
            (request.by == URDOS_ES10_BY_ICCID &&
             (!about.described || request.id_len != URDOS_PROFILE_ICCID_LEN || memcmp(wanted, about.iccid, URDOS_PROFILE_ICCID_LEN) != 0)) ||
            (request.by == URDOS_ES10_BY_CLASS && (!about.described || request.profile_class != about.profile_class))) {
            continue;
        }
        memset(&profile, 0, sizeof(profile));
        profile.present = URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE;
        profile.aid = about.aid;
        profile.aid_len = URDOS_PROFILE_AID_LEN;
        profile.state = (about.state == (uint8_t)URDOS_PROFILE_ENABLED) ? URDOS_ES10_STATE_ENABLED : URDOS_ES10_STATE_DISABLED;
        if (about.described) {
            profile.present |= URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR;
            profile.iccid = about.iccid;
            profile.profile_class = about.profile_class;
            profile.ppr = about.ppr;
        }
        /* What the metadata holds beside the registry's members; the request's octets are not read any more, so its buffer takes them. */
        if (urdos_metadata_read(card->platform, (uint16_t)(slot - 1u), request.members, &profile, card->isdr.request, sizeof(card->isdr.request)) !=
            URDOS_PLATFORM_OK) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        /* A v3 peer's tag list naming 'BD' gets an Enterprise Profile's EnterpriseConfiguration (SGP.22 v3.1 clause 5.7.15). */
        if ((request.v3_members & (1u << URDOS_ES10_V3_ENTERPRISE_CONFIGURATION)) != 0u &&
            urdos_enterprise_load(card->platform, (uint16_t)(slot - 1u), enterprise, sizeof(enterprise), &e)) {
            profile.enterprise = e.der;
            profile.enterprise_len = e.der_len;
        }
        /*
         * MEP: "The enabledOnEsimPort data object is applicable for LPM with MEP only and SHALL indicate on
         * which eSIM Port a Profile is in Enabled state" (SGP.22 v3.1 clause 5.7.15, page 344): for a v3 peer's tag list
         * naming '9F24', in a card session that agreed an MEP mode (MANAGE LSI, Table 6e), for an Enabled Profile, on a card
         * that is one port of several (urdos_card_beside): a base of one LSE agrees MEP-B with one port (Table 6e '91' 1),
         * and that card answers as the card of one port did before the option, without it (register page UX-95).
         */
        if ((request.v3_members & (1u << URDOS_ES10_V3_ENABLED_ON_ESIM_PORT)) != 0u && urdos_card_beside(card) && card->mep_mode != (uint8_t)URDOS_MEP_SEP &&
            about.state == (uint8_t)URDOS_PROFILE_ENABLED && urdos_platform_profile_port(card->platform, (uint16_t)(slot - 1u), &profile.esim_port)) {
            profile.esim_port_set = true;
        }
        urdos_es10_profiles_add(out, &profile, request.members);
    }
    urdos_es10_profiles_end(out, mark);
    return URDOS_SW_OK;
}

/* ---- ES10c: EnableProfile, DisableProfile, DeleteProfile (SGP.22 v2.7 clauses 5.7.16 to 5.7.18) ---- */

enum { STATE_ENABLE, STATE_DISABLE, STATE_DELETE };
/* SGP.22 v3.1's further results (clause 5.7.16): commandError(7); disallowedInTestMode(4) is urdos/es10_profile.h's; a v3 peer's alone. */
#define ENABLE_COMMAND_ERROR 7u
/* SGP.22 v3.1 clause 5.7.16: noEsimPortAvailable(10). */
#define ENABLE_NO_ESIM_PORT 10u

/*
 * The answer of one of the three: the response in the Case 4 command, and in the alternative Case 3 command (P1 '90')
 * the status its clause gives the result, with no response data.
 */
static urdos_sw state_answer(const urdos_card *card, urdos_der_out *out, unsigned kind, uint32_t result)
{
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;

    if (card->isdr.case3) {
        (void)((kind == STATE_ENABLE)    ? urdos_es10_enable_status(result, &sw)
               : (kind == STATE_DISABLE) ? urdos_es10_disable_status(result, &sw)
                                         : urdos_es10_delete_status(result, &sw));
        return sw;
    }
    if (kind == STATE_ENABLE) {
        urdos_es10_enable_response(out, result);
    } else if (kind == STATE_DISABLE) {
        urdos_es10_disable_response(out, result);
    } else {
        urdos_es10_delete_response(out, result);
    }
    return URDOS_SW_OK;
}

/*
 * The slot of the profile a request names, or URDOS_SLOT_NONE: by its ISD-P AID whole, or by an ICCID the registry
 * has. A profile that is being installed is none yet, and the default file system is no profile.
 */
static uint16_t named_profile(const urdos_card *card, const urdos_es10_state_request *request, urdos_profile_about *about)
{
    uint16_t slot;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        bool same;

        if (!urdos_platform_profile_about(card->platform, slot, about) ||
            (about->state != (uint8_t)URDOS_PROFILE_ENABLED && about->state != (uint8_t)URDOS_PROFILE_DISABLED)) {
            continue;
        }
        if (request->by == URDOS_ES10_BY_AID) {
            same = request->id_len == URDOS_PROFILE_AID_LEN && memcmp(request->id, about->aid, URDOS_PROFILE_AID_LEN) == 0;
        } else {
            same = about->described && request->id_len == URDOS_PROFILE_ICCID_LEN && memcmp(request->id, about->iccid, URDOS_PROFILE_ICCID_LEN) == 0;
        }
        if (same) {
            return slot;
        }
    }
    return URDOS_SLOT_NONE;
}

/* The slot and record of the profile enabled on eSIM Port `port` (MEP), or URDOS_SLOT_NONE with none there. */
static uint16_t enabled_on(const urdos_card *card, uint8_t port, urdos_profile_about *about)
{
    uint16_t slot = URDOS_SLOT_NONE;
    bool enabled = false;

    if (!urdos_platform_current_on(card->platform, port, &slot, &enabled) || !enabled || !urdos_platform_profile_about(card->platform, slot, about)) {
        memset(about, 0, sizeof(*about));
        return URDOS_SLOT_NONE;
    }
    return slot;
}

/* The profile enabled on the card's own eSIM Port (port 0 for a card alone), or URDOS_SLOT_NONE with the card on the default file system. */
static uint16_t enabled_profile(const urdos_card *card, urdos_profile_about *about)
{
    return enabled_on(card, card->mep_port, about);
}

/* MEP: a bit for each eSIM Port of the build that has an Enabled Profile (urdos_mep_enable_port's `in_use`). */
static uint32_t ports_in_use(const urdos_card *card)
{
    urdos_profile_about about;
    uint32_t in_use = 0u;
    uint8_t port;

    for (port = 0u; port < URDOS_MEP_ENABLED_MAX; port++) {
        if (enabled_on(card, port, &about) != URDOS_SLOT_NONE) {
            in_use |= 1u << port;
        }
    }
    return in_use;
}

/*
 * The operational profile to come back to after the test profiles (clause 5.7.16), when it is still there and disabled;
 * `port`: the one it was enabled on ("before the (first) Test Profile was enabled on the Target Port", SGP.22 v3.1 page
 * 346), URDOS_MEP_PORTS_MAX for any.
 */
static uint16_t resume_on(const urdos_card *card, uint8_t port)
{
    urdos_profile_about about;
    uint16_t slot;
    uint8_t its = 0u;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, &about) && about.resume && about.state == (uint8_t)URDOS_PROFILE_DISABLED &&
            (port == URDOS_MEP_PORTS_MAX || (urdos_platform_profile_port(card->platform, slot, &its) && its == port))) {
            return slot;
        }
    }
    return URDOS_SLOT_NONE;
}

static uint16_t resume_profile(const urdos_card *card)
{
    return resume_on(card, URDOS_MEP_PORTS_MAX);
}

/*
 * Whether the card of eSIM Port `port` can open the profile of a slot: its room within the table the port gave for that
 * card's profile (the card's own for its port, and for a card alone).
 */
static bool fits_port(const urdos_card *card, uint8_t port, uint16_t slot)
{
    const urdos_card *there = urdos_card_of_port(card, port);
    uint8_t state = 0u;
    uint16_t room = 0u;

    if (there == NULL) {
        there = card;
    }
    return slot == URDOS_SLOT_NONE || (urdos_platform_profile_info(card->platform, slot, &state, &room) && room <= there->profile_entries);
}

/*
 * MEP: whether CAT is initialised on eSIM Port `port` (SGP.22 v3.1 clauses 2.12 and 5.7.17): the card of that port had a
 * TERMINAL PROFILE in its card session that offers REFRESH, as the card's own test is (urdos_terminal_offers(card, 3u, 8u)).
 * A port with no card of this program (a card alone asked of another port) has none.
 */
static bool cat_on_port(const urdos_card *card, uint8_t port)
{
    const urdos_card *there = (port == card->mep_port) ? card : urdos_card_of_port(card, port);

    return there != NULL && there->powered && urdos_terminal_offers(there, 3u, 8u);
}

/* The bytes that blind the signature's point multiplication: the card's random numbers (urdos/rsp_pki.h). */
bool urdos_isdr_blind(void *context, uint8_t *out, size_t len)
{
    return urdos_card_random((urdos_card *)context, out, len) == URDOS_SW_OK;
}

/*
 * The notifications of one profile for one event: "as many Notifications as configured in its metadata
 * (notificationConfigurationInfo) in the format of OtherSignedNotification" (clauses 5.7.16 to 5.7.18). The request
 * buffer is their scratch: the request has been read by then.
 */
static bool notify(urdos_card *card, uint16_t slot, uint8_t event)
{
    unsigned made = 0u;

    if (slot == URDOS_SLOT_NONE ||
        urdos_notify_generate(card->platform, slot, event, card->isdr.request, sizeof(card->isdr.request), urdos_isdr_blind, card, &made) == URDOS_NOTIFY_OK) {
        return true;
    }
    /* "In failure cases, the eUICC SHALL not generate any Notifications": nor, here, make the change. */
    urdos_tx_doom(&card->platform->tx);
    return false;
}

bool urdos_isdr_notify_event(urdos_card *card, uint16_t slot, uint8_t event)
{
    return notify(card, slot, event);
}

/* Whether the profile of a slot is a Test Profile by the registry's class; no slot, or one never described, is none. */
static bool test_profile(const urdos_card *card, uint16_t slot)
{
    urdos_profile_about about;

    return slot != URDOS_SLOT_NONE && urdos_platform_profile_about(card->platform, slot, &about) && about.described &&
           about.profile_class == URDOS_ES10_CLASS_TEST;
}

/* The notifications of a switch; `marked_v3`: the change was marked by a v3 peer (the mark record's bit, A338). */
static bool notify_switch(urdos_card *card, uint16_t off, uint16_t on, bool marked_v3)
{
    bool v3 = urdos_isdr_v3_peer(card) || marked_v3;

    /* A personalization session of the MNO-SD of the profile that goes: its blocks are that profile's. */
    urdos_sd_personalisation_end(card);
    /*
     * A338: a version 3 peer's change alone: "Even if configured in its Metadata, the eUICC will never generate
     * Notifications related to the Enabling or Disabling of a Test Profile. In addition, no Notifications will be
     * generated for an Operational Profile when switching to or from a Test Profile" (SGP.22 v3.1 clause 2.4.5.3, page 36;
     * clause 5.7.16, page 352). SGP.22 v2.7 has no such exception: a v2 peer's switch makes what the metadata configures.
     */
    if (v3 && (test_profile(card, off) || test_profile(card, on))) {
        return true;
    }
    /*
     * SGP.32 v1.3 clause 5.9.22: "Upon enabling the Emergency Profile, the eUICC SHALL NOT generate any
     * Notifications"; its disabling "MAY", and the card does not. The marks a REFRESH or a start carries out too.
     */
    if (urdos_emergency_quiet(card, off, on)) {
        return true;
    }
    return notify(card, off, URDOS_ES10_EVENT_DISABLE) && notify(card, on, URDOS_ES10_EVENT_ENABLE);
}

bool urdos_isdr_notify_switch(urdos_card *card, uint16_t off, uint16_t on)
{
    return notify_switch(card, off, on, false);
}

bool urdos_isdr_carry_out(urdos_card *card, uint16_t off, uint16_t on)
{
    /* A338: the peer's word from the marks, which the carrying out removes. */
    bool marked_v3 = urdos_platform_marked_v3(card->platform);

    return urdos_platform_carry_out(card->platform) == URDOS_PLATFORM_OK && notify_switch(card, off, on, marked_v3);
}

/*
 * The change. Without the refresh flag it is written, and carried out by the card once the command's transaction
 * holds (urdos_card_after_switch). With it (clauses 5.7.16, 5.7.17) it is marked, and REFRESH goes to the terminal:
 * "eUICC Profile State Change" mode where the terminal offers it (TS 102 223 v18.3 byte 34 b6), else "UICC Reset"
 * ('09' and '04', clause 8.6). A terminal that sent no TERMINAL PROFILE in this card session, or offers no REFRESH
 * (byte 3 b8), gets none: the marks wait for the reset, which carries them out (urdos_card_power_on, urdos_card_reset).
 * A REFRESH issued in a command whose storage does not hold is taken back with it (card.c restores the proactive state).
 */
static bool switch_to(urdos_card *card, uint8_t port, uint16_t off, uint16_t on, bool refresh)
{
    if (!refresh) {
        if (urdos_platform_switch_on(card->platform, port, off, on) != URDOS_PLATFORM_OK || !urdos_isdr_notify_switch(card, off, on)) {
            return false;
        }
        /* MEP: on another eSIM Port than the card's own, that port's card carries it out at its next command (core/src/card.c). */
        card->switch_due = true;
        return true;
    }
    /* The peer's version with the marks (A338): a v3 peer's change makes no Notification to or from a Test Profile at its carrying out. */
    if (urdos_platform_mark_switch_on(card->platform, port, off, on, urdos_isdr_v3_peer(card)) != URDOS_PLATFORM_OK) {
        return false;
    }
    /* A slot an application holds (the IPAe's chain of commands): the runtime issues it at the next free turn (toolkit.c). */
    card->toolkit.refresh_owed = !urdos_isdr_issue_refresh(card);
    return true;
}

bool urdos_isdr_issue_refresh(urdos_card *card)
{
    /*
     * SGP.32 v1.3 clause 5.9.5: the memory reset of 'BF64' that deleted the enabled profile sends REFRESH "with mode
     * "UICC Reset""; SGP.22 v3.1 clauses 3.3.2 and 3.3.3 step 4 say the same of 'BF34', and SGP.22 v2.7 clause 5.7.19
     * names no mode, so both forms send it in that mode, whatever the terminal offers besides.
     */
    bool reset = card->isdr.refresh_reset;

    card->isdr.refresh_reset = false;
    /* The profile is the one of this card session's TERMINAL PROFILE, and none is offered before it (toolkit.c). */
    return urdos_terminal_offers(card, 3u, 8u) &&
           urdos_proactive_issue(card, URDOS_OWNER_RUNTIME, URDOS_CAT_REFRESH,
                                 (!reset && urdos_terminal_offers(card, 34u, 6u)) ? URDOS_REFRESH_PROFILE_STATE_CHANGE : URDOS_REFRESH_UICC_RESET,
                                 URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

/*
 * SGP.22 v2.7 clause 5.7.15: "If there is a Profile state change ongoing (i.e. during an enable, disable or
 * eUICCMemoryReset command requiring a REFRESH)". An enable or a disable is ongoing while its marks are there, the
 * REFRESH sent or not (they wait for the reset when the terminal offers none); a memory reset's while its REFRESH is
 * owed by the command or held by the proactive session.
 */
static bool state_change_ongoing(const urdos_card *card)
{
    uint16_t off;
    uint16_t on;

    return urdos_platform_marked(card->platform, &off, &on) || card->refresh_due || card->toolkit.refresh_owed ||
           (card->proactive.state != URDOS_PROACTIVE_IDLE && card->proactive.owner == URDOS_OWNER_RUNTIME &&
            card->proactive.type == URDOS_CAT_REFRESH);
}

/* MEP: whether the marked change is this card's eSIM Port's; on a card of one port always. */
static bool marked_here(const urdos_card *card)
{
    uint8_t port = 0u;

    return !urdos_card_beside(card) || (urdos_platform_marked_port(card->platform, &port) && port == card->mep_port);
}

void urdos_isdr_refresh_ended(urdos_card *card, bool performed, uint8_t mode)
{
    uint16_t off;
    uint16_t on;
    bool seeded;
    bool done;

    if (card->platform == NULL) {
        return;
    }
    /*
     * Nothing marked: the REFRESH of a memory reset, whose change was made with it; the mode still asks the state after ATR.
     * MEP: a change marked for another eSIM Port is that port's card's, and is nothing here.
     */
    if (!urdos_platform_marked(card->platform, &off, &on) || !marked_here(card)) {
        if (performed && mode == URDOS_REFRESH_PROFILE_STATE_CHANGE) {
            urdos_card_after_refresh(card);
        }
        return;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return;
    }
    /*
     * "Upon reception of the Terminal Response with result 'command performed successfully' ... disable the currently
     * Enabled Profile (if any) and Enable the target Profile"; with "temporary problem" or "permanent problem" not, and
     * "Subsequent actions are implementation specific": the marks go, so that the device can ask again.
     */
    done = performed ? urdos_isdr_carry_out(card, off, on) : urdos_platform_unmark(card->platform) == URDOS_PLATFORM_OK;
    /*
     * TS 102 223 v18.3 clause 6.4.7, "eUICC Profile State Change": the card "internally closes all logical channels
     * except channel 0 ..., resets the UICC to the 'default state after UICC activation and ATR' ... and resets the PIN
     * status before sending the response for the TERMINAL RESPONSE".
     */
    if (urdos_card_own_commit(card, seeded, done) && performed) {
        if (mode == URDOS_REFRESH_PROFILE_STATE_CHANGE) {
            urdos_card_after_refresh(card);
        } else {
            /* "UICC Reset": the card keeps what it has open until the terminal resets it, beside other ports too (card_look). */
            card->port_held = true;
        }
    }
    /*
     * SGP.32 v1.3 clause 3.3.1 step 8b: a profile an eUICC Package marked "to be disabled and deleted" is deleted once its
     * REFRESH was performed, and loses its mark when it was refused (core/src/psmo.c deletes only a disabled profile; one
     * the card still has open in "UICC Reset" mode waits for the start).
     */
    (void)urdos_psmo_carry_out(card);
}

/*
 * EnableProfile. In the order of the clause: a proactive session first (the card answers catBusy, which the clause
 * allows; it does not end a session it did not start for the device), then the target's state, the rules of the
 * enabled profile, the test profile's rule.
 * The channels are closed with the switch, after the commit, never for a request that is refused.
 */
static urdos_sw enable_profile(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_state_request request;
    urdos_profile_about target;
    urdos_profile_about current;
    uint16_t target_slot;
    uint16_t current_slot;
    uint16_t resume;
    uint32_t result;
    uint8_t port = URDOS_MEP_PORT_NONE;

    if (urdos_es10_enable_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (card->proactive.state != URDOS_PROACTIVE_IDLE) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_CAT_BUSY);
    }
    /*
     * The Target Port of the agreed MEP mode (SGP.22 v3.1 clause 5.7.16, urdos/mep.h); one eSIM Port when
     * none was agreed. commandError and noEsimPortAvailable are v3.1's: a v2 peer gets undefinedError.
     */
    {
        /* MEP: every port of the build with an Enabled Profile is in use, whichever card asks. */
        uint32_t in_use = ports_in_use(card);
        urdos_mep_port_answer port_answer = urdos_mep_enable_port(card->mep_mode, (card->mep_ports != 0u) ? card->mep_ports : 1u, in_use,
                                                                  card->mep_port, request.target_port, &port);

        if (port_answer != URDOS_MEP_PORT_OK) {
            return state_answer(card, out, STATE_ENABLE,
                                !urdos_isdr_v3_peer(card)                              ? URDOS_ES10_ENABLE_UNDEFINED_ERROR
                                : (port_answer == URDOS_MEP_PORT_NO_ESIM_PORT_AVAILABLE) ? ENABLE_NO_ESIM_PORT
                                                                                       : ENABLE_COMMAND_ERROR);
        }
    }
    target_slot = named_profile(card, &request, &target);
    if (target_slot == URDOS_SLOT_NONE) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_ICCID_OR_AID_NOT_FOUND);
    }
    if (target.state != (uint8_t)URDOS_PROFILE_DISABLED) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_PROFILE_NOT_IN_DISABLED_STATE);
    }
    /* "disables implicitly the Profile currently enabled on the Target Port, if any" (SGP.22 v3.1 clause 5.7.16, page 345). */
    current_slot = enabled_on(card, port, &current);
    /*
     * The Emergency Profile is enabled and disabled by the Emergency Mechanism alone (SGP.32 v1.3 clauses 3.4.1 step 1 and
     * 5.9.22): undefinedError for it as the target, and while it is enabled (E3-8).
     */
    if (urdos_emergency_is(card, target_slot) || urdos_emergency_is(card, current_slot)) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_UNDEFINED_ERROR);
    }
    /*
     * "If the target Profile is not a Test Profile: check if the Profile Policy Rules of the currently Enabled Profile
     * allow its disabling." Clause 5.7.16 and clause 3.2.1 step 4 name the Test Profile alone; clause 2.4.5.2 (page 29)
     * is the rule of the Provisioning Profile, "usable, even if the currently enabled Operational Profile is subject to
     * Profile Policy Rule 'ppr1' ... the eUICC SHALL allow this operation and implicitly disable the currently enabled
     * Operational Profile regardless of the Profile Policy Rule"; SGP.32 v1.3 clause 2.4.5.2 takes it as SGP.22 has it.
     */
    if (target.profile_class != URDOS_ES10_CLASS_TEST && target.profile_class != URDOS_ES10_CLASS_PROVISIONING &&
        current_slot != URDOS_SLOT_NONE && (current.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_DISALLOWED_BY_POLICY);
    }
    /*
     * "verify that the Target Profile ... is allowed by the Reference Enterprise Rule" (SGP.22
     * v3.1 clause 5.7.16, page 346; core/src/enterprise.c): disallowedByEnterpriseRule(6) for
     * a v3 peer, disallowedByPolicy for a v2 peer, whose type has no 6.
     */
    if (urdos_enterprise_enable_refused_on(card->platform, port, target_slot)) {
        return state_answer(card, out, STATE_ENABLE,
                            urdos_isdr_v3_peer(card) ? URDOS_ENTERPRISE_ENABLE_DISALLOWED : URDOS_ES10_ENABLE_DISALLOWED_BY_POLICY);
    }
    /* With a test profile enabled: another test profile, or the operational profile enabled before the first test profile was. */
    resume = resume_on(card, port);
    if (current_slot != URDOS_SLOT_NONE && current.profile_class == URDOS_ES10_CLASS_TEST && target.profile_class != URDOS_ES10_CLASS_TEST &&
        target_slot != resume) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_WRONG_PROFILE_REENABLING);
    }
    if (!fits_port(card, port, target_slot)) {
        return state_answer(card, out, STATE_ENABLE, URDOS_ES10_ENABLE_UNDEFINED_ERROR);
    }
    /*
     * MEP: the REFRESH goes "to the Device on the Target Port" (clause 5.7.16, page 347), and a card issues
     * proactive commands in its own CAT session alone: a change with the refreshFlag whose Target Port is not the Command
     * Port (the SEP Target Port 0 asked on another LSE) is refused before anything is written, commandError for a v3 peer and undefinedError for a v2.
     */
    if (request.refresh && port != card->mep_port) {
        return state_answer(card, out, STATE_ENABLE, urdos_isdr_v3_peer(card) ? ENABLE_COMMAND_ERROR : URDOS_ES10_ENABLE_UNDEFINED_ERROR);
    }
    /*
     * The mark: set on an operational profile that gives way to a test profile; kept from one test profile to
     * another; gone once a profile that is not a test profile is enabled.
     */
    if (target.profile_class == URDOS_ES10_CLASS_TEST) {
        result = (current_slot != URDOS_SLOT_NONE && current.profile_class == URDOS_ES10_CLASS_OPERATIONAL &&
                  urdos_platform_profile_resume_on(card->platform, port, current_slot) != URDOS_PLATFORM_OK)
                     ? URDOS_ES10_ENABLE_UNDEFINED_ERROR
                     : URDOS_ES10_ENABLE_OK;
    } else {
        result = (urdos_platform_profile_resume_on(card->platform, port, URDOS_SLOT_NONE) != URDOS_PLATFORM_OK) ? URDOS_ES10_ENABLE_UNDEFINED_ERROR
                                                                                                                   : URDOS_ES10_ENABLE_OK;
    }
    /*
     * SGP.22 v3.1 for a v3 peer (clause 5.7.16, page 347): "If CAT is not initialised, the eUICC SHALL
     * return an error code commandError"; a v2 peer's mark waits for the reset (urdos_mep_refresh_rule).
     */
    if (result == URDOS_ES10_ENABLE_OK && request.refresh &&
        urdos_mep_refresh_rule(urdos_isdr_v3_peer(card), false, urdos_terminal_offers(card, 3u, 8u)) == URDOS_MEP_REFRESH_COMMAND_ERROR) {
        return state_answer(card, out, STATE_ENABLE, ENABLE_COMMAND_ERROR);
    }
    if (result == URDOS_ES10_ENABLE_OK && !switch_to(card, port, current_slot, target_slot, request.refresh)) {
        result = URDOS_ES10_ENABLE_UNDEFINED_ERROR;
    }
    return state_answer(card, out, STATE_ENABLE, result);
}

/*
 * DisableProfile: the target is the enabled profile. A test profile gives way to the operational profile that was
 * enabled before the first test profile, when it is still there; with none the card is on its default file system.
 */
static urdos_sw disable_profile(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_state_request request;
    urdos_profile_about target;
    uint16_t target_slot;
    uint16_t next = URDOS_SLOT_NONE;
    uint32_t result;
    uint8_t port = 0u;

    if (urdos_es10_disable_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (card->proactive.state != URDOS_PROACTIVE_IDLE) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_CAT_BUSY);
    }
    target_slot = named_profile(card, &request, &target);
    if (target_slot == URDOS_SLOT_NONE) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_ICCID_OR_AID_NOT_FOUND);
    }
    if (target.state != (uint8_t)URDOS_PROFILE_ENABLED) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_PROFILE_NOT_IN_ENABLED_STATE);
    }
    /* The Emergency Profile "SHALL remain enabled until the IoT Device disables it again using the ES10b.DisableEmergencyProfile function" (clause 5.9.22, E3-8). */
    if (urdos_emergency_is(card, target_slot)) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_UNDEFINED_ERROR);
    }
    /* "If the currently Enabled Profile is not a Test Profile: check if the Profile Policy Rules of the target Profile allows its disabling." */
    if (target.profile_class != URDOS_ES10_CLASS_TEST && (target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR1)) != 0u) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_DISALLOWED_BY_POLICY);
    }
    /* The Target Port is the one the profile is enabled on (MEP). */
    (void)urdos_platform_profile_port(card->platform, target_slot, &port);
    /*
     * "For an MEP eUICC with more than one currently Enabled Profile: check if the Target Profile is not an Enterprise
     * Profile with the Reference Enterprise Rule indicating priorityEnterpriseProfile" (SGP.22 v3.1 clause 5.7.17, page
     * 350): disallowedByEnterpriseRule(6) for a v3 peer, disallowedByPolicy for a v2 peer, as at enabling.
     */
    if (target.profile_class != URDOS_ES10_CLASS_TEST && urdos_platform_enabled_count(card->platform) > 1u &&
        urdos_enterprise_priority_holder(card->platform, target_slot)) {
        return state_answer(card, out, STATE_DISABLE,
                            urdos_isdr_v3_peer(card) ? URDOS_ES10_DISABLE_DISALLOWED_BY_ENTERPRISE_RULE : URDOS_ES10_DISABLE_DISALLOWED_BY_POLICY);
    }
    /*
     * MEP-B (SGP.22 v3.1 clause 2.12, page 77): DisableProfile is sent on the Target Port "if CAT is initialised on the
     * Target Port"; "If CAT is not initialised on the Target Port, ES10c.DisableProfile can be sent on any eSIM Port", and
     * the profile is disabled "immediately if CAT has not been initialised on the Target Port" (clause 5.7.17, page 351).
     * Sent on another port while CAT is initialised on the Target Port: commandError for a v3 peer, undefinedError for a v2.
     */
    if (port != card->mep_port) {
        if (cat_on_port(card, port)) {
            return state_answer(card, out, STATE_DISABLE,
                                urdos_isdr_v3_peer(card) ? URDOS_ES10_DISABLE_COMMAND_ERROR : URDOS_ES10_DISABLE_UNDEFINED_ERROR);
        }
        request.refresh = false;
    }
    if (target.profile_class == URDOS_ES10_CLASS_TEST) {
        next = resume_on(card, port);
    }
    if (!fits_port(card, port, next)) {
        return state_answer(card, out, STATE_DISABLE, URDOS_ES10_DISABLE_UNDEFINED_ERROR);
    }
    /* SGP.22 v3.1 for a v3 peer: disabled "immediately if CAT has not been initialised on the Target Port" (page 351, E3-15). */
    if (request.refresh &&
        urdos_mep_refresh_rule(urdos_isdr_v3_peer(card), true, urdos_terminal_offers(card, 3u, 8u)) == URDOS_MEP_REFRESH_AT_ONCE) {
        request.refresh = false;
    }
    result = (urdos_platform_profile_resume_on(card->platform, port, URDOS_SLOT_NONE) == URDOS_PLATFORM_OK &&
              switch_to(card, port, target_slot, next, request.refresh))
                 ? URDOS_ES10_DISABLE_OK
                 : URDOS_ES10_DISABLE_UNDEFINED_ERROR;
    return state_answer(card, out, STATE_DISABLE, result);
}

/* DeleteProfile: a disabled profile whose rules allow its deletion, its pages wiped and free, its record gone. */
static urdos_sw delete_profile(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_state_request request;
    urdos_profile_about target;
    uint16_t target_slot;

    if (urdos_es10_delete_decode(card->isdr.request, request_len, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    target_slot = named_profile(card, &request, &target);
    if (target_slot == URDOS_SLOT_NONE) {
        return state_answer(card, out, STATE_DELETE, URDOS_ES10_DELETE_ICCID_OR_AID_NOT_FOUND);
    }
    if (target.state != (uint8_t)URDOS_PROFILE_DISABLED) {
        return state_answer(card, out, STATE_DELETE, URDOS_ES10_DELETE_PROFILE_NOT_IN_DISABLED_STATE);
    }
    if ((target.ppr & URDOS_ES10_BIT(URDOS_ES10_PPR2)) != 0u) {
        return state_answer(card, out, STATE_DELETE, URDOS_ES10_DELETE_DISALLOWED_BY_POLICY);
    }
    /* SGP.22 v3.1 for a v3 peer: disallowedInTestMode(4) while a Test Profile is enabled and the target is none (E3-14). */
    if (urdos_isdr_v3_peer(card) && target.profile_class != URDOS_ES10_CLASS_TEST) {
        urdos_profile_about current;

        if (enabled_profile(card, &current) != URDOS_SLOT_NONE && current.profile_class == URDOS_ES10_CLASS_TEST) {
            return state_answer(card, out, STATE_DELETE, URDOS_ES10_DELETE_DISALLOWED_IN_TEST_MODE);
        }
    }
    /* The notifications first: their configuration is in the metadata the drop removes. */
    return state_answer(card, out, STATE_DELETE,
                        (notify(card, target_slot, URDOS_ES10_EVENT_DELETE) && urdos_platform_profile_drop(card->platform, target_slot) == URDOS_PLATFORM_OK)
                            ? URDOS_ES10_DELETE_OK
                            : URDOS_ES10_DELETE_UNDEFINED_ERROR);
}

/* ---- eUICCMemoryReset (SGP.22 v2.7 clause 5.7.19, 'BF34'; SGP.32 v1.3 clause 5.9.5, 'BF64') ---- */

/*
 * Whether a reset's options select a profile: operational ones by deleteOperationalProfiles; test profiles by
 * deleteFieldLoadedTestProfiles, or deletePreLoadedTestProfiles for those made with the card; provisioning ones by
 * deleteProvisioningProfiles. A profile the registry has no class for is taken as operational.
 */
static bool reset_selects(const urdos_profile_about *about, uint32_t options)
{
    uint8_t profile_class = about->described ? about->profile_class : URDOS_ES10_CLASS_OPERATIONAL;

    if (profile_class == URDOS_ES10_CLASS_TEST) {
        return (options & (about->preinstalled ? (uint32_t)URDOS_ES10_RESET_PRE_LOADED_TEST_PROFILES : (uint32_t)URDOS_ES10_RESET_FIELD_LOADED_TEST_PROFILES)) != 0u;
    }
    if (profile_class == URDOS_ES10_CLASS_PROVISIONING) {
        return (options & (uint32_t)URDOS_ES10_RESET_PROVISIONING_PROFILES) != 0u;
    }
    return (options & (uint32_t)URDOS_ES10_RESET_OPERATIONAL_PROFILES) != 0u;
}

/* How many profiles the options select, and whether the enabled one is among them. Nothing is written. */
static unsigned reset_count(const urdos_card *card, uint32_t options, bool *enabled_selected)
{
    urdos_profile_about about;
    unsigned count = 0u;
    uint16_t slot;

    *enabled_selected = false;
    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (urdos_platform_profile_about(card->platform, slot, &about) &&
            (about.state == (uint8_t)URDOS_PROFILE_ENABLED || about.state == (uint8_t)URDOS_PROFILE_DISABLED) && reset_selects(&about, options)) {
            count++;
            *enabled_selected = *enabled_selected || about.state == (uint8_t)URDOS_PROFILE_ENABLED;
        }
    }
    return count;
}

/*
 * The work of a reset, in the transaction that is open, the same whether the command does it or a start carries
 * it on: for each selected profile its notifications ("For each deleted Profile, the eUICC SHALL generate as
 * many Notifications as configured in its Profile Metadata"), then the profile with its metadata, the card's
 * open profile given up first when it is the one; the default SM-DP+ address back to the one the card was made
 * with; the test profile's mark gone; the intent last. SGP.32 v1.3 clause 5.9.5 (page 130) adds, with any
 * profile option, "Reset any authorisation previously granted to use the Profile Rollback Mechanism" and the
 * record of the profile the Fallback Profile replaced; with resetEimConfigData "remove all eIM Configuration
 * Data", the association token's counter kept (clause 2.11.1.1.1); with resetImmediateEnableConfig the
 * immediate enabling configuration (core/src/eim_config.c and core/src/psmo.c keep those).
 */
/* The options of clause 5.9.5 that delete profiles. */
#define RESET_PROFILE_OPTIONS                                                                                                       \
    ((uint32_t)URDOS_ES10_RESET_OPERATIONAL_PROFILES | (uint32_t)URDOS_ES10_RESET_FIELD_LOADED_TEST_PROFILES |                     \
     (uint32_t)URDOS_ES10_RESET_PRE_LOADED_TEST_PROFILES | (uint32_t)URDOS_ES10_RESET_PROVISIONING_PROFILES)

/*
 * A356: the intent's first octet carries, beside the form, that the reset owes the previous Operational
 * Profile its enabling again (SGP.22 v3.1 clause 5.7.19, page 355), decided by the command
 * (urdos_isdr_reset_continue has no RSP session to ask, and the enabled Test Profile may be gone by then).
 */
#define INTENT_RESUME 0x80u

/*
 * MEP: the profile of `slot`, enabled on another eSIM Port and deleted by the reset, closed on that port's card; that card
 * mounts its port's default file system before its next command (core/src/card.c card_look) and, when it is powered, sends
 * its own REFRESH "UICC Reset" as the command's card does (register page of MEP: SGP.22 v3.1 clause 3.3.2 step 4 gives MEP
 * "an LSI COMMAND proactive command with "UICC Platform Reset"", which the card does not have).
 */
static void reset_other_port(urdos_card *card, uint16_t slot)
{
    uint8_t port;

    for (port = 0u; port < URDOS_MEP_ENABLED_MAX; port++) {
        urdos_card *there = urdos_card_of_port(card, port);

        if (there == NULL || there == card || there->profile == NULL || !there->profile->open || there->profile->view || there->profile->slot != slot) {
            continue;
        }
        urdos_platform_profile_close(there->profile);
        /* What a port held for its "UICC Reset" (port_held) is gone with the profile: that card shows its port's default file system at its next command. */
        there->port_held = false;
        if (there->powered) {
            there->refresh_due = true;
            there->isdr.refresh_reset = true;
        }
    }
}

static bool reset_work(urdos_card *card, uint32_t options, bool resume_after)
{
    urdos_profile_about about;
    uint8_t *initial = card->isdr.response;
    size_t initial_len = 0u;
    uint16_t slot;
    /* Read before the deletions: the mark of the previous Operational Profile goes with the reset (below). */
    uint16_t resume = resume_after ? resume_profile(card) : URDOS_SLOT_NONE;

    for (slot = 0u; slot < card->platform->shape.slots; slot++) {
        if (!urdos_platform_profile_about(card->platform, slot, &about) ||
            (about.state != (uint8_t)URDOS_PROFILE_ENABLED && about.state != (uint8_t)URDOS_PROFILE_DISABLED) || !reset_selects(&about, options)) {
            continue;
        }
        if (!notify(card, slot, URDOS_ES10_EVENT_DELETE)) {
            return false;
        }
        if (card->profile != NULL && card->profile->open && card->profile->slot == slot) {
            urdos_platform_profile_close(card->profile);
        }
        /* MEP: and the card of another eSIM Port that has it open, which shows its port's default file system after. */
        reset_other_port(card, slot);
        if (urdos_platform_profile_drop(card->platform, slot) != URDOS_PLATFORM_OK) {
            return false;
        }
    }
    /*
     * "If the command was sent while a Test Profile was in Enabled state and this Profile was deleted by the command and an
     * Operational Profile was in Enabled state before the (first) Test Profile was enabled and this Operational Profile was
     * not deleted by the command, then this previous Operational Profile SHALL be enabled again" (SGP.22 v3.1 clause
     * 5.7.19, page 355; a v3 peer's reset alone, INTENT_RESUME). The deleted Test Profile's REFRESH ("UICC Reset") is the
     * command's already; no Notification for the Operational Profile that comes back from a Test Profile (clause 2.4.5.3,
     * page 36). resume_profile reads a disabled profile alone: once enabled (a start that carries the reset on
     * after a cut behind this step) it is not enabled twice.
     */
    if (resume != URDOS_SLOT_NONE) {
        uint8_t its = 0u;

        /* MEP: on the port it was enabled on before the Test Profile (its record's, urdos_platform_profile_port). */
        if (!urdos_platform_profile_port(card->platform, resume, &its) || !fits_port(card, its, resume) ||
            urdos_platform_switch_on(card->platform, its, URDOS_SLOT_NONE, resume) != URDOS_PLATFORM_OK) {
            return false;
        }
        /* The command's switch_due is set already (the Test Profile was the enabled one); a start mounts what is enabled. */
    }
    if ((options & RESET_PROFILE_OPTIONS) != 0u && !urdos_psmo_reset_mechanisms(card->platform)) {
        return false;
    }
    if ((options & (uint32_t)URDOS_ES10_RESET_EIM_CONFIG_DATA) != 0u && !urdos_eim_config_reset(card->platform)) {
        return false;
    }
    if ((options & (uint32_t)URDOS_ES10_RESET_IMMEDIATE_ENABLE_CONFIG) != 0u && !urdos_psmo_reset_immediate(card->platform)) {
        return false;
    }
    /* "Reset the Default SM-DP+ address to its initial value": the card's initial one, or none when it was made with none. */
    if ((options & (uint32_t)URDOS_ES10_RESET_DEFAULT_SMDP_ADDRESS) != 0u) {
        if (!urdos_platform_get(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, initial, 255u, &initial_len)) {
            initial_len = 0u;
        }
        if (urdos_platform_put(card->platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, initial, initial_len) != URDOS_PLATFORM_OK) {
            return false;
        }
    }
    /* A one-time key pair kept for a retry goes with the session state (SGP.22 v2.7 clause 3.1.5). */
    return urdos_platform_profile_resume(card->platform, URDOS_SLOT_NONE) == URDOS_PLATFORM_OK &&
           urdos_platform_put(card->platform, URDOS_PLATFORM_RSP_OT_KEY, NULL, 0u) == URDOS_PLATFORM_OK &&
           urdos_platform_put(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, NULL, 0u) == URDOS_PLATFORM_OK;
}

/*
 * Whether a reset with these options owes the previous Operational Profile its enabling (clause 5.7.19 of SGP.22 v3.1, page
 * 355): the enabled profile is a Test Profile the options delete, and the Operational Profile marked when the first Test
 * Profile was enabled is there, disabled, and not selected. Nothing is written.
 */
static bool resume_owed(const urdos_card *card, uint32_t options)
{
    urdos_profile_about current;
    urdos_profile_about marked;
    uint16_t resume = resume_profile(card);

    return enabled_profile(card, &current) != URDOS_SLOT_NONE && current.described && current.profile_class == URDOS_ES10_CLASS_TEST &&
           reset_selects(&current, options) && resume != URDOS_SLOT_NONE && urdos_platform_profile_about(card->platform, resume, &marked) &&
           !reset_selects(&marked, options);
}

bool urdos_isdr_reset_pending(const urdos_card *card)
{
    uint8_t intent[5];
    size_t len = 0u;

    return card->platform != NULL && urdos_platform_get(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len) && len == 5u;
}

bool urdos_isdr_reset_continue(urdos_card *card)
{
    uint8_t intent[5];
    size_t len = 0u;

    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len) || len != 5u) {
        return false;
    }
    return reset_work(card, ((uint32_t)intent[1] << 24) | ((uint32_t)intent[2] << 16) | ((uint32_t)intent[3] << 8) | intent[4],
                      (intent[0] & INTENT_RESUME) != 0u);
}

/*
 * The command. Every refusal is decided first; then the intent is on the storage (a checkpoint of the command's
 * transaction), so a power cut after it is a reset the next start carries on, "atomic and non-reversible in case of
 * external interruptions"; then the work. Work that fails for another reason is undone and the intent with it, "the
 * command SHALL stop and SHALL leave the eUICC and the involved Profiles in their original states": undefinedError.
 * A cut between the checkpoint and the commit is answered with '65 81' (memory changed) and carried on at the next start.
 */
static urdos_sw memory_reset(urdos_card *card, size_t request_len, urdos_der_out *out, urdos_es10_form form)
{
    urdos_es10_memory_reset request;
    urdos_es10_memory_reset_results results;
    uint8_t intent[5];
    bool enabled_selected = false;
    bool eims;
    unsigned count;

    if (urdos_es10_memory_reset_request(card->isdr.request, request_len, form, &request) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&results, 0, sizeof(results));
    count = reset_count(card, request.options, &enabled_selected);
    /* resetEimResult: ok when there was eIM Configuration Data to remove, nothingToDelete when there was none (clause 5.9.5). */
    eims = urdos_eim_config_any(card->platform);
    /*
     * "In case there is an Enabled Profile with a proactive session ongoing ... terminate the command and return error
     * code 'catBusy'": an enabled profile, whichever profiles the options select (clause 5.7.19, page 225).
     */
    if (request.unnamed) {
        results.result = URDOS_ES10_MEMORY_RESET_UNDEFINED_ERROR;
    } else if (urdos_emergency_active(card)) {
        /*
         * "If the Emergency Profile is enabled, terminate the command and return error code ecallActive"
         * (SGP.32 v1.3 clause 5.9.5, page 130); SGP.22's resetResult has no such code: undefinedError.
         */
        results.result = (form == URDOS_ES10_SGP32) ? URDOS_ES10_MEMORY_RESET_ECALL_ACTIVE : URDOS_ES10_MEMORY_RESET_UNDEFINED_ERROR;
    } else if (profile_enabled(card) && card->proactive.state != URDOS_PROACTIVE_IDLE) {
        results.result = URDOS_ES10_MEMORY_RESET_CAT_BUSY;
    } else {
        intent[0] = (uint8_t)form;
        if (urdos_isdr_v3_peer(card) && form == URDOS_ES10_SGP22 && resume_owed(card, request.options)) {
            intent[0] |= INTENT_RESUME;
        }
        intent[1] = (uint8_t)(request.options >> 24);
        intent[2] = (uint8_t)(request.options >> 16);
        intent[3] = (uint8_t)(request.options >> 8);
        intent[4] = (uint8_t)request.options;
        if (urdos_platform_put(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent)) != URDOS_PLATFORM_OK ||
            !urdos_tx_checkpoint(urdos_card_tx(card))) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        card->part_committed = true;
        if (!reset_work(card, request.options, (intent[0] & INTENT_RESUME) != 0u)) {
            /* Undone, and the profile back; memory is unchanged only once the storage holds the intent's removal: '65 81' until then. */
            urdos_tx_abort(urdos_card_tx(card));
            if (!urdos_tx_begin(urdos_card_tx(card)) || urdos_platform_put(card->platform, URDOS_PLATFORM_MEMORY_RESET_INTENT, NULL, 0u) != URDOS_PLATFORM_OK ||
                !urdos_tx_checkpoint(urdos_card_tx(card))) {
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            card->part_committed = false;
            if (!card->profile->open) {
                (void)urdos_card_mount_current(card);
            }
            results.result = URDOS_ES10_MEMORY_RESET_UNDEFINED_ERROR;
        } else {
            results.result = (count != 0u) ? URDOS_ES10_MEMORY_RESET_OK : URDOS_ES10_MEMORY_RESET_NOTHING_TO_DELETE;
            /* "If an Enabled Profile was deleted, the ISD-R SHALL send a REFRESH proactive command to the Device." */
            if (enabled_selected) {
                card->switch_due = true;
                card->refresh_due = true;
                card->isdr.refresh_reset = true;
            }
            /*
             * SGP.32 v1.3 clause 3.6: "If an eUICC Memory Reset ... is successfully processed during an RSP session, the
             * eUICC SHALL discard its session state"; SGP.22 v2.7 clause 3.1.5 the same for a download under way. In the
             * command's transaction: an ISD-P the session was making goes with it (urdos_rsp_end).
             */
            urdos_rsp_end(card);
        }
    }
    /*
     * SGP.32's two further results, when their bits were set and the reset went on: the eIM Configuration Data, and
     * the immediate enabling configuration, both supported, so neither eimResetNotSupported nor resetIECNotSupported.
     */
    if (form == URDOS_ES10_SGP32 && (results.result == URDOS_ES10_MEMORY_RESET_OK || results.result == URDOS_ES10_MEMORY_RESET_NOTHING_TO_DELETE)) {
        results.has_eim_result = (request.options & (uint32_t)URDOS_ES10_RESET_EIM_CONFIG_DATA) != 0u;
        results.eim_result = eims ? URDOS_ES10_RESET_EIM_OK : URDOS_ES10_RESET_EIM_NOTHING_TO_DELETE;
        results.has_iec_result = (request.options & (uint32_t)URDOS_ES10_RESET_IMMEDIATE_ENABLE_CONFIG) != 0u;
        results.iec_result = URDOS_ES10_RESET_IEC_OK;
    }
    return urdos_es10_memory_reset_response(out, form, &results) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

static urdos_sw memory_reset_sgp22(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return memory_reset(card, request_len, out, URDOS_ES10_SGP22);
}

static urdos_sw memory_reset_sgp32(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    return memory_reset(card, request_len, out, URDOS_ES10_SGP32);
}

/*
 * GetRAT, SGP.22 v2.7 clause 5.7.22 and SGP.32 v1.3 clause 5.9.13: the card's Rules Authorisation Table as it was made
 * with it (urdos/rat.h), "in the same order as stored in the eUICC". A card made without one has a table with no rule,
 * where "A PPR MAY be 'forbidden' for all Profile Owners by not defining any related PPAR" (clause 2.9.2.1) holds for
 * both. A stored table that does not read is no answer.
 */
static urdos_sw get_rat(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_es10_status status = urdos_es10_rat_request(card->isdr.request, request_len);
    size_t len = 0u;

    if (status != URDOS_ES10_FINE) {
        return refused(status);
    }
    if (!urdos_rat_load(card->platform, card->isdr.request, URDOS_ISDR_REQUEST_MAX, &len)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return urdos_es10_rat_response_stored(out, card->isdr.request, len) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* The functions that are built, by the number of their tag 'BF xx'. One that the gate knows and this does not have is unknown to the card. */
static es10_function *built(uint32_t tag_number)
{
    switch (tag_number) {
    case 0x20u:
        return get_euicc_info1;
    case 0x21u:
        return urdos_rsp_prepare_download;
    case 0x22u:
        return get_euicc_info2;
    case 0x28u:
        return urdos_isdr_list_notification;
    case 0x29u:
        return urdos_isdr_set_nickname;
    case 0x2Bu:
        return urdos_isdr_retrieve_notifications;
    case 0x2Du:
        return get_profiles_info;
    case 0x2Eu:
        return urdos_rsp_get_challenge;
    case 0x30u:
        return urdos_isdr_remove_notification;
    case 0x31u:
        return enable_profile;
    case 0x32u:
        return disable_profile;
    case 0x33u:
        return delete_profile;
    case 0x34u:
        return memory_reset_sgp22;
    /* LoadCRL of SGP.22 v2.7 (clause 5.7.12; core/src/rsp_session.c). */
    case 0x35u:
        return urdos_rsp_load_crl;
    case 0x38u:
        return urdos_rsp_authenticate_server;
    case 0x3Cu:
        return get_configured_addresses;
    case 0x41u:
        return urdos_rsp_cancel_session;
    case 0x3Eu:
        return get_eid;
    case 0x3Fu:
        return set_default_dp_address_sgp22;
    case 0x43u:
        return get_rat;
    /* SGP.22 v3.1 clause 5.7.25: Remote Profile Management, an LPAd's alone (urdos/rpm.h). */
    case 0x44u:
        return urdos_rpm_load_package;
    /* The ES10 functions of SGP.22 v3.1 (core/src/rsp_session.c). */
    case 0x45u:
        return urdos_rsp_verify_smds_response;
    case 0x4Bu:
        return urdos_rsp_verify_device_change;
    case 0x4Du:
        return urdos_rsp_prepare_device_change;
    case 0x60u:
        return urdos_rsp_verify_smdp_response;
    case 0x62u:
        return urdos_rsp_verify_profile_recovery;
    /* SGP.32 v1.3: LoadEuiccPackage, the eIM configuration, the IPA's own functions. */
    case 0x51u:
        return urdos_eim_load_package;
    case 0x55u:
        return urdos_eim_get_configuration;
    case 0x56u:
        return get_certs;
    case 0x57u:
        return urdos_eim_add_initial;
    case 0x58u:
        return urdos_eim_rollback;
    case 0x59u:
        return urdos_eim_configure_immediate;
    case 0x5Au:
        return urdos_eim_immediate_enable;
    /* The Emergency Mechanism (SGP.32 v1.3 clauses 5.9.22 and 5.9.23; core/src/emergency.c). */
    case 0x5Bu:
        return urdos_eim_enable_emergency;
    case 0x5Cu:
        return urdos_eim_disable_emergency;
    case 0x5Du:
        return urdos_eim_execute_fallback;
    case 0x5Eu:
        return urdos_eim_return_from_fallback;
    case 0x5Fu:
        return urdos_isdr_get_connectivity;
    case 0x64u:
        return memory_reset_sgp32;
    case 0x65u:
        return set_default_dp_address_sgp32;
    default:
        return NULL;
    }
}

urdos_isdr_es10 *urdos_isdr_function(uint32_t tag_number)
{
    return built(tag_number);
}

/*
 * The functions whose response can be longer than the memory the card has for it, and that answer a request the
 * same however often it is asked while nothing else comes between: GetProfilesInfo (a profile's members are some
 * 2,400 octets at their bounds, SGP.22 v2.7 clause 5.7.15, and the profiles are not counted) and
 * RetrieveNotificationsList (an Other Notification with its two certificates is some 1,300, clause 5.7.10), and
 * ListNotification (sixteen Other Notifications and four results at 286 octets of metadata each, clause 5.7.9).
 * GetCerts is not one: a curve's two certificates are at most URDOS_ISDR_CERTIFICATES_MAX, which the image tool
 * holds them to, so its response fits the buffer whole (SGP.32 v1.3 clause 5.9.10). GetEimConfigurationData is one
 * (clause 5.9.18: four eIMs with their certificates are some 8,000 octets); LoadEuiccPackage is not (it changes
 * the card, signs and counts; its result is bounded to fit the buffer, core/src/eim_package.h). Their response is
 * counted, its first piece made whole and every next one made again for the GET RESPONSE that asks for it
 * (core/src/resp.c), each pass from the request as it came (ISO/IEC 7816-4 chaining, which SGP.22 v2.7 clause
 * 5.7.2 names for a response over 256 octets). Nothing that changes the card, signs or draws is made again.
 */
static bool made_again(uint32_t tag_number)
{
    return tag_number == 0x2Du || tag_number == 0x28u || tag_number == 0x2Bu || tag_number == 0x55u;
}

/* One pass of the kept request's function: whole into `out` when `from` is the whole length, else the window. */
static bool again_pass(urdos_card *card, urdos_der_out *w)
{
    es10_function *run = built(card->isdr.again_tag);

    if (run == NULL || card->isdr.again_len > URDOS_ISDR_AGAIN_MAX) {
        return false;
    }
    memcpy(card->isdr.request, card->isdr.again, card->isdr.again_len);
    return run(card, card->isdr.again_len, w) == URDOS_SW_OK && w->ok;
}

static bool again_window(urdos_card *card, uint32_t from, uint8_t *out, uint16_t len)
{
    urdos_der_out w;

    urdos_der_out_window(&w, out, len, card->pending_again_total, from);
    return again_pass(card, &w) && urdos_der_out_length(&w) == card->pending_again_total;
}

/*
 * A response too long for the response buffer: counted, its first piece made now, the rest made again for GET RESPONSE.
 * A count that does not hold is no answer.
 */
static urdos_sw long_answer(urdos_card *card, urdos_response *resp)
{
    urdos_der_out w;
    size_t total;
    uint16_t first;

    urdos_der_out_count(&w);
    if (!again_pass(card, &w)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    total = urdos_der_out_length(&w);
    first = (uint16_t)((total > URDOS_RESPONSE_MAX) ? URDOS_RESPONSE_MAX : total);
    urdos_der_out_window(&w, resp->buf, first, total, 0u);
    if (!again_pass(card, &w) || urdos_der_out_length(&w) != total) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    resp->len = first;
    urdos_pending_again(card, again_window, (uint32_t)total, first);
    return URDOS_SW_OK;
}

/*
 * The request is whole: one DER object and nothing behind it, or '6A 80'; a function the gate does not know,
 * '6A 88'; one the terminal did not declare itself for, '69 85' (the documents name no status for that).
 */
static urdos_sw function(urdos_card *card, urdos_response *resp)
{
    urdos_isdr *isdr = &card->isdr;
    urdos_der_item item;
    urdos_der_out w;
    es10_function *run;
    const uint8_t *data;
    size_t len = 0u;
    size_t at = 0u;
    urdos_sw sw;
    uint8_t who;

    if (urdos_der_in_next(isdr->request, isdr->request_len, &at, &item) != URDOS_DER_IN_ITEM || at != isdr->request_len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * The terminal's "poll now", PollNowRequest [PRIVATE 96] (urdos/ipae_ext.h), unsigned and outside the
     * gate of clause 3.8.2 (an IPAe's device declares no IPAd); no ES10 function, so neither ESipa nor an
     * eIM's package reaches it (built() has it not). A card without the IPAe has no such object: '6A88'.
     */
    if (item.tag == URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, URDOS_EXT_POLL_NOW_TAG) && !isdr->case3) {
        if (!urdos_ipae_supported(card)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        urdos_der_out_begin(&w, isdr->response, sizeof(isdr->response));
        sw = urdos_ipae_poll_now(card, isdr->request_len, &w);
        data = urdos_der_out_data(&w, &len);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (data == NULL || len == 0u || len > URDOS_RESPONSE_MAX) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        resp->len = (uint16_t)len;
        memcpy(resp->buf, data, len);
        return URDOS_SW_OK;
    }
    if (URDOS_DER_FORM(item.tag) != URDOS_DER_CONTEXT_CONSTRUCTED || URDOS_DER_NUMBER(item.tag) > 0xFFu) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * "with the exception of P1 which SHALL be set to '90'": a form the three state functions have and no other, so the
     * P1 is wrong for any other request whatever the terminal declared.
     */
    if (isdr->case3 && (URDOS_DER_NUMBER(item.tag) < 0x31u || URDOS_DER_NUMBER(item.tag) > 0x33u)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * IpaeActivationRequest is the IoT Device's, sent with the transport of SGP.22 v2.7 clause 5.7.2 (SGP.32 v1.3 clause
     * 3.8.4), and no ES10 function of clause 5.9: the gate of clause 3.8.2 on the IPAd's declaration is not its own, and a
     * device that declared nothing may send it too.
     */
    if (URDOS_DER_NUMBER(item.tag) == 0x42u && !isdr->case3) {
        urdos_der_out_begin(&w, isdr->response, sizeof(isdr->response));
        /*
         * SGP.22 v2.7's LpaeActivationRequest for a Device that declared '83' and no IPAd
         * (core/src/lpae.c), SGP.32 v1.3's IpaeActivationRequest otherwise: the same tag.
         */
        sw = urdos_lpae_request_is_sgp22(card) ? urdos_lpae_activation(card, isdr->request_len, &w) : urdos_ipae_activation(card, isdr->request_len, &w);
        data = urdos_der_out_data(&w, &len);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (data == NULL || len == 0u || len > URDOS_RESPONSE_MAX) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        resp->len = (uint16_t)len;
        memcpy(resp->buf, data, len);
        return URDOS_SW_OK;
    }
    who = urdos_isdr_gate(URDOS_DER_NUMBER(item.tag));
    if (who == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if ((who & urdos_isdr_declared(card)) == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * While the IPAe's own session is open the terminal's function that would open or join an RSP session, or change
     * what that session may be changing, is held: '69 85', the answer SGP.22 v2.7 clauses 3.1.5 and 5.7.2 give an
     * ES10 command the eUICC does not take now, and the IPAe's session is left as it was. A GetEUICCChallenge does
     * not discard it (clause 5.7.7 would: the register's deviation, site-docs/register/ud-05-rsp-one-session.md).
     */
    if (urdos_isdr_held(URDOS_DER_NUMBER(item.tag)) && urdos_ipae_holds(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    run = built(URDOS_DER_NUMBER(item.tag));
    /* A memory reset's REFRESH mode belongs to the command that set it (urdos_isdr_issue_refresh takes it at its end). */
    isdr->refresh_reset = false;
    /*
     * Clause 5.7.2: while a change waits for its REFRESH the eUICC "MAY reject any other ES10 command with the status word
     * '69 85'". The card refuses the four that change profiles, whose marks would meet; what reads goes on.
     */
    {
        uint16_t off;
        uint16_t on;

        if (((URDOS_DER_NUMBER(item.tag) >= 0x31u && URDOS_DER_NUMBER(item.tag) <= 0x34u) || URDOS_DER_NUMBER(item.tag) == 0x44u ||
             URDOS_DER_NUMBER(item.tag) == 0x64u) &&
            urdos_platform_marked(card->platform, &off, &on)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (run == NULL) {
        /* The gate knows it and the card has not built it: unknown to the card. */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * SGP.32 v1.3 clause 5.9.15: ImmediateEnable needs "the previous ES10 function" to have been the LoadBoundProfilePackage
     * that installed the profile, "except for Notification retrieval commands": any other function ends that context
     * (core/src/psmo.c). A response made again is not a new function, so made_again's passes do not come here.
     */
    if (!urdos_psmo_es10_called(card, URDOS_DER_NUMBER(item.tag))) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The request of a function that may be made again, kept before the function takes its buffer for scratch. */
    isdr->again_tag = 0u;
    if (made_again(URDOS_DER_NUMBER(item.tag)) && isdr->request_len <= URDOS_ISDR_AGAIN_MAX) {
        memcpy(isdr->again, isdr->request, isdr->request_len);
        isdr->again_len = isdr->request_len;
        isdr->again_tag = (uint8_t)URDOS_DER_NUMBER(item.tag);
    }
    urdos_der_out_begin(&w, isdr->response, sizeof(isdr->response));
    sw = run(card, isdr->request_len, &w);
    /* The session this GetEUICCChallenge opened is the terminal's (the IPAe's own run in process, not here). */
    if (URDOS_DER_NUMBER(item.tag) == 0x2Eu && sw == URDOS_SW_OK && isdr->session.state != (uint8_t)URDOS_RSP_IDLE) {
        isdr->session.terminal = true;
    }
    if (sw == URDOS_SW_OK && !isdr->case3 && !w.ok && isdr->again_tag != 0u) {
        return long_answer(card, resp);
    }
    if (sw != URDOS_SW_OK || isdr->case3) {
        /* The Case 3 command's answer is its status alone: "the response data SHALL not be present". */
        return sw;
    }
    data = urdos_der_out_data(&w, &len);
    if (data == NULL || len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The first piece is this command's response; what is behind it waits where it is for the GET RESPONSE commands that fetch it. */
    resp->len = (uint16_t)((len > URDOS_RESPONSE_MAX) ? URDOS_RESPONSE_MAX : len);
    memcpy(resp->buf, data, resp->len);
    if (len > URDOS_RESPONSE_MAX) {
        urdos_pending_more(card, &data[URDOS_RESPONSE_MAX], (uint16_t)(len - URDOS_RESPONSE_MAX));
    }
    return URDOS_SW_OK;
}

/*
 * GET DATA at the keyless ISD-R and at the ECASD without its EUM key set (the reference-card comparison, row
 * 6). Both are security domains (SGP.22 v2.7 Annex A), and a security domain takes GET DATA outside any
 * secure channel (CIC v2.1 clause 5.5.2; GPCS v2.4 clause 11.3). Neither holds an object of GPCS v2.4 clause
 * 11.3.2.1: no keys, so 'E0' is the empty Key Information Template (CIC v2.1 clause 5.5.2.2: "A response of
 * 'E000' or 'E002C000' shall be returned"), and every other tag is "Referenced data not found" (GPCS v2.4
 * Table 11-31). The data field "shall be empty" (clause 11.3.2.2) but for the tags whose row is a case 4
 * command (urdos_ram_command_of: 'E1', which names a key these domains do not have, and the others that
 * carry a data field): for any other tag the command's P3 is Le (core/src/card.c), so a data field is
 * refused '67 00' before this handler. Row A2: an ISO class reaches it too (GPCS v2.4
 * Table 11-27), and its answer is the object's value alone (clause 11.3.3.1); for 'E0' without keys CIC v2.1
 * clause 5.5.2.2: "If an ISO Class Byte is used: An empty response or a response of 'C000' shall be
 * returned". The empty one, as urdos_sd_get_data gives it (core/src/sd_cmd.c). '2F00' with
 * the data field clause 11.3.2.2 asks for, "a tag list shall be present and coded as '5C 00'", is
 * "Referenced data not found": no application is under these domains; any other data field is wrong data, as
 * urdos_sd_get_data's applications() answers it. A9: '66' is the domain's Card Recognition Data, "Security
 * Domains shall support at least the following data object tags: ... Tag '66'" (GPCS v2.4 clause 11.3.2.1),
 * written by urdos_sd_write_keyless_recognition (core/src/sd_cmd.c), the '73' alone with an ISO class.
 */
urdos_sw urdos_isdr_get_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    static const uint8_t TAG_LIST[2] = { 0x5Cu, 0x00u };

    (void)card;
    resp->len = 0u;
    if (cmd->p1 == 0x00u && cmd->p2 == 0xE0u) {
        if ((cmd->cla & 0x80u) != 0u) {
            resp->buf[0] = 0xE0u;
            resp->buf[1] = 0x00u;
            resp->len = 2u;
        }
        return URDOS_SW_OK;
    }
    if (cmd->p1 == 0x2Fu && cmd->p2 == 0x00u) {
        if (cmd->data_len != sizeof(TAG_LIST) || memcmp(cmd->data, TAG_LIST, sizeof(TAG_LIST)) != 0) {
            return URDOS_SW_INCORRECT_DATA;
        }
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (cmd->p1 == 0x00u && cmd->p2 == 0x66u) {
        size_t len = urdos_sd_write_keyless_recognition(resp->buf, URDOS_RESPONSE_MAX, (cmd->cla & 0x80u) != 0u);

        if (len == 0u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        resp->len = (uint16_t)len;
        return URDOS_SW_OK;
    }
    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

urdos_sw urdos_cmd_store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_isdr *isdr = &card->isdr;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;
    urdos_sw sw;

    /* STORE DATA is a security domain's command: with none selected on this channel the card has no such instruction. */
    if (card->sel.application != URDOS_APPLICATION_ISD_R) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    if ((cmd->p1 & (uint8_t)~P1_LAST_BLOCK) != P1_ES10 && (cmd->p1 & (uint8_t)~P1_LAST_BLOCK) != P1_ES10_CASE3) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /*
     * The bound profile package goes to the RSP session command by command (SGP.22 v2.7 clause 2.5.5), not collected: a
     * segment is a chain of its own. The same gate as for any function: the declaration of the LPAd or the IPAd.
     */
    if ((cmd->p1 & (uint8_t)~P1_LAST_BLOCK) == P1_ES10 && urdos_rsp_takes(card, cmd)) {
        if ((urdos_isdr_gate(0x36u) & urdos_isdr_declared(card)) == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /*
         * A segment of the terminal's while the IPAe's session is open would go into that session's package (the IPAe's
         * own segments go to the loader in process, core/src/esipa_download.c): held, and nothing of it is taken.
         */
        if (urdos_isdr_held(0x36u) && urdos_ipae_holds(card)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        urdos_isdr_clear(card);
        return urdos_rsp_load_command(card, cmd, resp);
    }
    /* A first block begins a request, whatever was being put together before; a later one continues the same request on its channel. */
    if (cmd->p2 == 0u) {
        urdos_isdr_clear(card);
        isdr->channel = card->channel;
        isdr->case3 = (cmd->p1 & (uint8_t)~P1_LAST_BLOCK) == P1_ES10_CASE3;
    } else if (!isdr->collecting || isdr->channel != card->channel || cmd->p2 != isdr->next_block ||
               isdr->case3 != ((cmd->p1 & (uint8_t)~P1_LAST_BLOCK) == P1_ES10_CASE3)) {
        /* The blocks of one request are of one form. */
        urdos_isdr_clear(card);
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len > URDOS_ISDR_REQUEST_MAX - isdr->request_len) {
        urdos_isdr_clear(card);
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    memcpy(&isdr->request[isdr->request_len], cmd->data, cmd->data_len);
    isdr->request_len = (uint16_t)(isdr->request_len + cmd->data_len);
    if (!last) {
        /* The block number is one octet: a request of more than 256 blocks is none. */
        if (cmd->p2 == 0xFFu) {
            urdos_isdr_clear(card);
            return URDOS_SW_INCORRECT_P1P2;
        }
        isdr->collecting = true;
        isdr->next_block = (uint8_t)(cmd->p2 + 1u);
        return URDOS_SW_OK;
    }
    sw = function(card, resp);
    urdos_isdr_clear(card);
    return sw;
}
