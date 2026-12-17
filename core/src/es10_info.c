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
 * UrdOS: the ES10 codec of the functions that read or set the eUICC's own data (core/include/urdos/es10_info.h).
 *
 * Both modules are "AUTOMATIC TAGS, EXTENSIBILITY IMPLIED" (SGP.22 v2.7 clause 2.4a, SGP.32 v1.3 clause 2.1.3), and three
 * rules of ITU-T X.680 (02/2021) decide every tag below:
 *  - a list of members with no tag written in it gets [0], [1], ... in its order (clauses 25.3 and 25.10); one written
 *    tag in the list and none is given, so EUICCInfo2's ppVersion and sasAcreditationNumber keep the tags of their types;
 *  - a tag, written or given, takes the place of the type's own (implicit), so "[5] Certificate" is 'A5' with the
 *    certificate's members in it;
 *  - except on a CHOICE with no tag of its own, where it is put around the alternative's (clause 31.2.7 c): GetCertsResponse
 *    is "[86] CHOICE", so 'BF56' holds the alternative under its own number, [0] certs or [1] getCertsError.
 * The types of this set have no member with a DEFAULT, no PrintableString and no INTEGER with a range.
 *
 * Extensibility: "the requirement on extensibility SHALL not apply to the eUICC" (SGP.22 v2.7 clause 2.4a; SGP.32 v1.3
 * clause 2.1.3 the same), so a card may refuse what it does not know. This one passes over a member it does not know at
 * the one place a later version of a type adds members, behind the last member the type has, and nowhere else.
 */
#include <string.h>

#include "urdos/es10_info.h"

/* ITU-T X.680 (02/2021) clause 8.4, Table 1: the universal tags of the types used here beside those of package.h. */
#define OCTET_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u)
#define UTF8_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 12u)
#define SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, (number))
#define CONTEXT_CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (number))
/* The application class, primitive: '5C' is [APPLICATION 28] and '5A' is [APPLICATION 26] (SGP.22 v2.7 clause 5.7.20). */
#define APPLICATION(number) URDOS_DER_TAG(0x40u, (number))
/* The data object of the EID, the one a GetEID tag list may name (SGP.22 v2.7 clause 5.7.20). */
#define TAG_EID 0x5Au
/* sasAcreditationNumber and additionalEuiccInfo (SGP.22 v2.7 clause 5.7.8): SIZE(0..64) characters, SIZE(0..32) octets. */
#define SAS_NUMBER_MAX 64u
#define ADDITIONAL_INFO_MAX 32u
#define NO_BOUND ((size_t)-1)
/* The two functions that have one tag in SGP.22 v2.7 and another in SGP.32 v1.3. */
#define SET_DEFAULT_DP_ADDRESS(form)                                                                                                  \
    (((form) == URDOS_ES10_SGP22) ? URDOS_ES10_SET_DEFAULT_DP_ADDRESS_SGP22 : URDOS_ES10_SET_DEFAULT_DP_ADDRESS_SGP32)
#define EUICC_MEMORY_RESET(form) (((form) == URDOS_ES10_SGP22) ? URDOS_ES10_EUICC_MEMORY_RESET_SGP22 : URDOS_ES10_EUICC_MEMORY_RESET_SGP32)

static const urdos_es10_function_row functions[] = {
/* A document has the function under the row's tag when the row names its interface there. */
#define ROW(name, number, type, if22, clause22, if32, clause32, builder)                                                              \
    { (number), URDOS_ES10_BUILDER_##builder, sizeof(if22) > 1u, sizeof(if32) > 1u },
    URDOS_ES10_FUNCTIONS(ROW)
#undef ROW
};

/* A value of an enumeration and the documents that have it. */
typedef struct {
    uint8_t value;
    bool sgp22;
    bool sgp32;
} code;

#define CODE(name, value, sgp22, sgp32) { (value), (sgp22), (sgp32) },
static const code set_default_dp_address_results[] = { URDOS_ES10_SET_DEFAULT_DP_ADDRESS_RESULTS(CODE) };
static const code memory_reset_results[] = { URDOS_ES10_MEMORY_RESET_RESULTS(CODE) };
static const code reset_eim_results[] = { URDOS_ES10_RESET_EIM_RESULTS(CODE) };
static const code reset_iec_results[] = { URDOS_ES10_RESET_IEC_RESULTS(CODE) };
static const code certs_errors[] = { URDOS_ES10_CERTS_ERRORS(CODE) };
static const code euicc_categories[] = { URDOS_ES10_EUICC_CATEGORIES(CODE) };
static const code ipa_modes[] = { URDOS_ES10_IPA_MODES(CODE) };
static const code reset_options[] = { URDOS_ES10_RESET_OPTIONS(CODE) };
#undef CODE

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))

static bool named(const code *table, size_t count, urdos_es10_form form, uint32_t value)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (table[i].value == value) {
            return (form == URDOS_ES10_SGP22) ? table[i].sgp22 : table[i].sgp32;
        }
    }
    return false;
}

/* ---- the function table ---- */

urdos_es10_status urdos_es10_request_tag(const uint8_t *data, size_t len, urdos_der_tag *tag)
{
    /*
     * The tag alone, whatever follows it: the first block of a Bound Profile Package is no value whole, and what its
     * length claims is for the decoder of the function to judge.
     */
    if (tag == NULL || urdos_der_in_head(data, len, tag, NULL) == 0u) {
        return URDOS_ES10_BAD;
    }
    return URDOS_ES10_FINE;
}

const urdos_es10_function_row *urdos_es10_function_of(urdos_der_tag tag)
{
    size_t i;

    for (i = 0u; i < COUNT(functions); i++) {
        if (tag == URDOS_ES10_TAG(functions[i].number)) {
            return &functions[i];
        }
    }
    return NULL;
}

/* ---- requests ---- */

/*
 * The request whole: one value of the function's tag that ends where the data ends, and in it the members of the type in
 * their order, each under its tag in the form its type has in DER (the members of these requests are strings, which DER
 * has in the primitive form only, ITU-T X.690 (02/2021) clause 10.2). found[i] and present[i] answer for members[i];
 * bit i of `optional` says that the type lets members[i] be absent. A member of a later version is taken behind the
 * last member only, after which no member of the type may come (urdos_der_walk_end).
 */
static urdos_es10_status request(const uint8_t *data, size_t len, urdos_es10_function function, const urdos_der_tag *members,
                                 uint32_t optional, size_t count, urdos_der_item *found, bool *present)
{
    urdos_der_item outer;
    urdos_der_walk walk;
    size_t i;

    for (i = 0u; i < count; i++) {
        /* A member that is not there is nothing, of no octets, for a caller that looks at it all the same. */
        memset(&found[i], 0, sizeof(found[i]));
        present[i] = false;
    }
    if (urdos_der_in_whole(data, len, URDOS_ES10_TAG((uint32_t)function), &outer) != URDOS_DER_FITS) {
        return URDOS_ES10_BAD;
    }
    urdos_der_walk_begin(&walk, outer.value, outer.length);
    for (i = 0u; i < count; i++) {
        present[i] = urdos_der_walk_take(&walk, members[i], &found[i]);
        if (!present[i] && (optional & ((uint32_t)1u << i)) == 0u) {
            return URDOS_ES10_BAD;
        }
    }
    return (urdos_der_walk_end(&walk, members, count, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS) ? URDOS_ES10_FINE : URDOS_ES10_BAD;
}

static urdos_es10_status no_member(const uint8_t *data, size_t len, urdos_es10_function function)
{
    return request(data, len, function, NULL, 0u, 0u, NULL, NULL);
}

urdos_es10_status urdos_es10_configured_addresses_request(const uint8_t *data, size_t len)
{
    return no_member(data, len, URDOS_ES10_GET_EUICC_CONFIGURED_ADDRESSES);
}

urdos_es10_status urdos_es10_euicc_info1_request(const uint8_t *data, size_t len)
{
    return no_member(data, len, URDOS_ES10_GET_EUICC_INFO1);
}

urdos_es10_status urdos_es10_euicc_info2_request(const uint8_t *data, size_t len)
{
    return no_member(data, len, URDOS_ES10_GET_EUICC_INFO2);
}

urdos_es10_status urdos_es10_euicc_challenge_request(const uint8_t *data, size_t len)
{
    return no_member(data, len, URDOS_ES10_GET_EUICC_CHALLENGE);
}

urdos_es10_status urdos_es10_rat_request(const uint8_t *data, size_t len)
{
    return no_member(data, len, URDOS_ES10_GET_RAT);
}

urdos_es10_status urdos_es10_set_default_dp_address_request(const uint8_t *data, size_t len, urdos_es10_form form,
                                                            urdos_es10_octets *address)
{
    /* SetDefaultDpAddressRequest ::= SEQUENCE { defaultDpAddress UTF8String }: the one member is [0]. */
    static const urdos_der_tag members[] = { CONTEXT(0u) };
    urdos_der_item found[1];
    bool present[1];

    if (address == NULL || request(data, len, SET_DEFAULT_DP_ADDRESS(form), members, 0u, 1u, found, present) != URDOS_ES10_FINE) {
        return URDOS_ES10_BAD;
    }
    /* ITU-T X.690 (02/2021) clause 8.23.10: the octets of a UTF8String are UTF-8; others are no value of the type. */
    if (!urdos_utf8(found[0].value, found[0].length, NULL)) {
        return URDOS_ES10_BAD;
    }
    address->data = found[0].value;
    address->length = found[0].length;
    return URDOS_ES10_FINE;
}

urdos_es10_status urdos_es10_eid_request(const uint8_t *data, size_t len)
{
    /* GetEuiccDataRequest ::= SEQUENCE { tagList [APPLICATION 28] Octet1 }. */
    static const urdos_der_tag members[] = { APPLICATION(28u) };
    urdos_der_item found[1];
    bool present[1];

    if (request(data, len, URDOS_ES10_GET_EID, members, 0u, 1u, found, present) != URDOS_ES10_FINE || found[0].length != 1u) {
        return URDOS_ES10_BAD;
    }
    return (found[0].value[0] == TAG_EID) ? URDOS_ES10_FINE : URDOS_ES10_TAG_LIST;
}

urdos_es10_status urdos_es10_memory_reset_request(const uint8_t *data, size_t len, urdos_es10_form form, urdos_es10_memory_reset *reset)
{
    /* EuiccMemoryResetRequest ::= SEQUENCE { resetOptions [2] BIT STRING }. */
    static const urdos_der_tag members[] = { CONTEXT(2u) };
    urdos_der_item found[1];
    bool present[1];
    urdos_der_bits bits;
    uint32_t known = 0u;
    bool beyond = false;
    size_t i;

    if (reset == NULL || request(data, len, EUICC_MEMORY_RESET(form), members, 0u, 1u, found, present) != URDOS_ES10_FINE) {
        return URDOS_ES10_BAD;
    }
    /* A string with named bits: one with a trailing 0 bit is not DER (ITU-T X.690 (02/2021) clause 11.2.2). */
    reset->options = 0u;
    if (!urdos_der_in_bits(found[0].value, found[0].length, true, &bits)) {
        return URDOS_ES10_BAD;
    }
    reset->options = urdos_der_bits_mask(bits, &beyond);
    for (i = 0u; i < COUNT(reset_options); i++) {
        if ((form == URDOS_ES10_SGP22) ? reset_options[i].sgp22 : reset_options[i].sgp32) {
            known |= (uint32_t)1u << reset_options[i].value;
        }
    }
    reset->unnamed = beyond || (reset->options & ~known) != 0u;
    return URDOS_ES10_FINE;
}

urdos_es10_status urdos_es10_certs_request(const uint8_t *data, size_t len, urdos_es10_certs *certs)
{
    /* GetCertsRequest ::= SEQUENCE { euiccCiPKId SubjectKeyIdentifier OPTIONAL }: [0], an OCTET STRING of any length. */
    static const urdos_der_tag members[] = { CONTEXT(0u) };
    urdos_der_item found[1];
    bool present[1];

    if (certs == NULL || request(data, len, URDOS_ES10_GET_CERTS, members, 1u, 1u, found, present) != URDOS_ES10_FINE) {
        return URDOS_ES10_BAD;
    }
    certs->has_ci_pkid = present[0];
    certs->ci_pkid.data = present[0] ? found[0].value : NULL;
    certs->ci_pkid.length = present[0] ? found[0].length : 0u;
    return URDOS_ES10_FINE;
}

/* ---- responses ---- */

/* Whether the output holds: in a whole pass, that there is data to hand out; a counted or windowed pass has none (core/src/isdr.c). */
static bool good(const urdos_der_out *out)
{
    return out->ok;
}

static void put_octets(urdos_der_out *out, urdos_der_tag tag, urdos_es10_octets octets, size_t most)
{
    if (octets.length > most) {
        urdos_der_out_refuse(out);
    }
    urdos_der_out_value(out, tag, octets.data, octets.length);
}

/* A UTF8String of at most `most` characters. */
static void put_text(urdos_der_out *out, urdos_der_tag tag, urdos_es10_octets text, size_t most)
{
    size_t characters = 0u;

    if (!urdos_utf8(text.data, text.length, &characters) || characters > most) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, tag, text.data, text.length);
}

/* SEQUENCE OF SubjectKeyIdentifier under `tag`: each an OCTET STRING with the tag of its type. */
static void put_key_identifiers(urdos_der_out *out, urdos_der_tag tag, const urdos_es10_octets *list, size_t count)
{
    size_t mark = urdos_der_out_mark(out);
    size_t i;

    if (list == NULL && count > 0u) {
        urdos_der_out_refuse(out);
        return;
    }
    for (i = count; i > 0u; i--) {
        urdos_der_out_value(out, OCTET_STRING, list[i - 1u].data, list[i - 1u].length);
    }
    urdos_der_out_head(out, tag, mark);
}

/* SEQUENCE OF VersionType under `tag`. */
static void put_versions(urdos_der_out *out, urdos_der_tag tag, const uint8_t *versions, size_t count)
{
    size_t mark = urdos_der_out_mark(out);
    size_t i;

    if (versions == NULL && count > 0u) {
        urdos_der_out_refuse(out);
        return;
    }
    for (i = count; i > 0u; i--) {
        urdos_der_out_value(out, OCTET_STRING, &versions[(i - 1u) * URDOS_ES10_VERSION], URDOS_ES10_VERSION);
    }
    urdos_der_out_head(out, tag, mark);
}

/* The function's tag and the length of everything written since `mark`: a response is closed. */
static void put_function(urdos_der_out *out, urdos_es10_function function, size_t mark)
{
    urdos_der_out_head(out, URDOS_ES10_TAG((uint32_t)function), mark);
}

/* A response of one result code: SEQUENCE { result INTEGER } under the function's tag, the member [0]. */
static void put_result(urdos_der_out *out, urdos_es10_function function, uint32_t result)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_der_out_unsigned(out, CONTEXT(0u), result);
    put_function(out, function, mark);
}

bool urdos_es10_configured_addresses_response(urdos_der_out *out, const urdos_es10_configured_addresses *addresses)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (addresses == NULL) {
        urdos_der_out_refuse(out);
        return false;
    }
    /* EuiccConfiguredAddressesResponse ::= SEQUENCE { defaultDpAddress UTF8String OPTIONAL, rootDsAddress UTF8String }. */
    mark = urdos_der_out_mark(out);
    put_text(out, CONTEXT(1u), addresses->root_ds_address, NO_BOUND);
    if (addresses->has_default_dp_address) {
        put_text(out, CONTEXT(0u), addresses->default_dp_address, NO_BOUND);
    }
    put_function(out, URDOS_ES10_GET_EUICC_CONFIGURED_ADDRESSES, mark);
    return good(out);
}

bool urdos_es10_set_default_dp_address_response(urdos_der_out *out, urdos_es10_form form, urdos_es10_set_default_dp_address_result result)
{
    if (out == NULL) {
        return false;
    }
    if (!named(set_default_dp_address_results, COUNT(set_default_dp_address_results), form, (uint32_t)result)) {
        urdos_der_out_refuse(out);
    }
    put_result(out, SET_DEFAULT_DP_ADDRESS(form), (uint32_t)result);
    return good(out);
}

bool urdos_es10_euicc_info1_response(urdos_der_out *out, const urdos_es10_euicc_info1 *info)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (info == NULL) {
        urdos_der_out_refuse(out);
        return false;
    }
    /* EUICCInfo1: svn [2], euiccCiPKIdListForVerification [9], euiccCiPKIdListForSigning [10], all written in the type. */
    mark = urdos_der_out_mark(out);
    put_key_identifiers(out, CONTEXT_CONSTRUCTED(10u), info->ci_pkid_signing, info->ci_pkid_signing_count);
    put_key_identifiers(out, CONTEXT_CONSTRUCTED(9u), info->ci_pkid_verification, info->ci_pkid_verification_count);
    urdos_der_out_value(out, CONTEXT(2u), info->svn, URDOS_ES10_VERSION);
    put_function(out, URDOS_ES10_GET_EUICC_INFO1, mark);
    return good(out);
}

/* iotSpecificInfo [20]: no member in SGP.22 v2.7 clause 5.7.8, four in SGP.32 v1.3 clause 5.9.2, numbered in the type. */
static void put_iot_specific_info(urdos_der_out *out, urdos_es10_form form, const urdos_es10_euicc_info2 *info)
{
    size_t mark = urdos_der_out_mark(out);

    if (form == URDOS_ES10_SGP32) {
        if (info->fallback_allowed_update_supported) {
            urdos_der_out_value(out, CONTEXT(3u), NULL, 0u);
        }
        if (info->fallback_supported) {
            urdos_der_out_value(out, CONTEXT(2u), NULL, 0u);
        }
        if (info->ecall_supported) {
            urdos_der_out_value(out, CONTEXT(1u), NULL, 0u);
        }
        /* "at least one must be present" (the type's own words on iotVersion). */
        if (info->iot_versions_count == 0u) {
            urdos_der_out_refuse(out);
        }
        put_versions(out, CONTEXT_CONSTRUCTED(0u), info->iot_versions, info->iot_versions_count);
    }
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(20u), mark);
}

bool urdos_es10_euicc_info2_response(urdos_der_out *out, urdos_es10_form form, const urdos_es10_euicc_info2 *info)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (info == NULL) {
        urdos_der_out_refuse(out);
        return false;
    }
    /* The members of the type from its last to its first; every tag but two is written in the type. */
    mark = urdos_der_out_mark(out);
    if (info->has_urdos_extensions) {
        /* urdosExtensions [PRIVATE 20] SEQUENCE { moduleVersion [0] INTEGER, operations [1] BIT STRING, pollNow [2] NULL OPTIONAL }. */
        size_t inner = urdos_der_out_mark(out);

        if (info->urdos_poll_now) {
            urdos_der_out_value(out, CONTEXT(2u), NULL, 0u);
        }
        urdos_der_out_bits_mask(out, CONTEXT(1u), info->urdos_operations);
        urdos_der_out_unsigned(out, CONTEXT(0u), info->urdos_version);
        urdos_der_out_head(out, URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 20u), inner);
    }
    if (info->has_minimum_security_level) {
        urdos_der_out_value(out, CONTEXT(21u), &info->minimum_security_level, 1u);
    }
    if (info->has_iot_specific_info) {
        put_iot_specific_info(out, form, info);
    }
    if (info->has_highest_svn) {
        urdos_der_out_value(out, CONTEXT(19u), info->highest_svn, URDOS_ES10_VERSION);
    }
    if (info->has_additional_euicc_info) {
        put_octets(out, CONTEXT(18u), info->additional_euicc_info, ADDITIONAL_INFO_MAX);
    }
    if (info->has_ci_pkid_signing_v3) {
        put_key_identifiers(out, CONTEXT_CONSTRUCTED(17u), info->ci_pkid_signing_v3, info->ci_pkid_signing_v3_count);
    }
    if (info->has_ipa_mode) {
        if (form == URDOS_ES10_SGP32 && !named(ipa_modes, COUNT(ipa_modes), form, info->ipa_mode)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, CONTEXT(16u), info->ipa_mode);
    }
    if (info->has_additional_profile_versions) {
        put_versions(out, CONTEXT_CONSTRUCTED(15u), info->additional_profile_versions, info->additional_profile_versions_count);
    }
    if (info->has_tre_product_reference) {
        put_text(out, CONTEXT(14u), info->tre_product_reference, NO_BOUND);
    }
    if (info->has_tre_properties) {
        urdos_der_out_bits(out, CONTEXT(13u), info->tre_properties);
    }
    if (info->has_certification_data) {
        /* CertificationDataObject ::= SEQUENCE { platformLabel UTF8String, discoveryBaseURL UTF8String }: [0] and [1]. */
        size_t inner = urdos_der_out_mark(out);

        put_text(out, CONTEXT(1u), info->discovery_base_url, NO_BOUND);
        put_text(out, CONTEXT(0u), info->platform_label, NO_BOUND);
        urdos_der_out_head(out, CONTEXT_CONSTRUCTED(12u), inner);
    }
    put_text(out, UTF8_STRING, info->sas_accreditation_number, SAS_NUMBER_MAX);
    urdos_der_out_value(out, OCTET_STRING, info->pp_version, URDOS_ES10_VERSION);
    if (info->has_forbidden_pprs) {
        urdos_der_out_bits(out, CONTEXT(25u), info->forbidden_pprs);
    }
    if (info->has_category) {
        if (!named(euicc_categories, COUNT(euicc_categories), form, (uint32_t)info->category)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, CONTEXT(11u), (uint32_t)info->category);
    }
    put_key_identifiers(out, CONTEXT_CONSTRUCTED(10u), info->ci_pkid_signing, info->ci_pkid_signing_count);
    put_key_identifiers(out, CONTEXT_CONSTRUCTED(9u), info->ci_pkid_verification, info->ci_pkid_verification_count);
    urdos_der_out_bits(out, CONTEXT(8u), info->rsp_capability);
    if (info->has_globalplatform_version) {
        urdos_der_out_value(out, CONTEXT(7u), info->globalplatform_version, URDOS_ES10_VERSION);
    }
    if (info->has_ts102241_version) {
        urdos_der_out_value(out, CONTEXT(6u), info->ts102241_version, URDOS_ES10_VERSION);
    }
    urdos_der_out_bits(out, CONTEXT(5u), info->uicc_capability);
    put_octets(out, CONTEXT(4u), info->ext_card_resource, NO_BOUND);
    urdos_der_out_value(out, CONTEXT(3u), info->firmware_version, URDOS_ES10_VERSION);
    urdos_der_out_value(out, CONTEXT(2u), info->svn, URDOS_ES10_VERSION);
    urdos_der_out_value(out, CONTEXT(1u), info->profile_version, URDOS_ES10_VERSION);
    put_function(out, URDOS_ES10_GET_EUICC_INFO2, mark);
    return good(out);
}

/* SEQUENCE { one Octet16 } under the function's tag. */
static bool put_octet16(urdos_der_out *out, urdos_es10_function function, urdos_der_tag tag, const uint8_t *value)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (value == NULL) {
        urdos_der_out_refuse(out);
        return false;
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_value(out, tag, value, URDOS_ES10_OCTET16);
    put_function(out, function, mark);
    return good(out);
}

bool urdos_es10_euicc_challenge_response(urdos_der_out *out, const uint8_t challenge[URDOS_ES10_OCTET16])
{
    /* GetEuiccChallengeResponse ::= SEQUENCE { euiccChallenge Octet16 }: [0]. */
    return put_octet16(out, URDOS_ES10_GET_EUICC_CHALLENGE, CONTEXT(0u), challenge);
}

bool urdos_es10_eid_response(urdos_der_out *out, const uint8_t eid[URDOS_ES10_OCTET16])
{
    /* GetEuiccDataResponse ::= SEQUENCE { eidValue [APPLICATION 26] Octet16 }. */
    return put_octet16(out, URDOS_ES10_GET_EID, APPLICATION(26u), eid);
}

/* OperatorId ::= SEQUENCE { mccMnc OCTET STRING (SIZE(3)), gid1 OCTET STRING OPTIONAL, gid2 OCTET STRING OPTIONAL }. */
static void put_operator(urdos_der_out *out, const urdos_es10_operator *operator_id)
{
    size_t mark = urdos_der_out_mark(out);

    if (operator_id->has_gid2) {
        urdos_der_out_value(out, CONTEXT(2u), operator_id->gid2.data, operator_id->gid2.length);
    }
    if (operator_id->has_gid1) {
        urdos_der_out_value(out, CONTEXT(1u), operator_id->gid1.data, operator_id->gid1.length);
    }
    urdos_der_out_value(out, CONTEXT(0u), operator_id->mcc_mnc, URDOS_ES10_MCC_MNC);
    urdos_der_out_head(out, SEQUENCE, mark);
}

bool urdos_es10_rat_response(urdos_der_out *out, const urdos_es10_rat_rule *rules, size_t count)
{
    size_t mark;
    size_t table;
    size_t r;

    if (out == NULL) {
        return false;
    }
    if (rules == NULL && count > 0u) {
        urdos_der_out_refuse(out);
        return false;
    }
    /*
     * GetRatResponse ::= SEQUENCE { rat RulesAuthorisationTable }: rat is [0], and in it each rule is a SEQUENCE of
     * pprIds [0], allowedOperators [1] and pprFlags [2].
     */
    mark = urdos_der_out_mark(out);
    table = mark;
    for (r = count; r > 0u; r--) {
        const urdos_es10_rat_rule *rule = &rules[r - 1u];
        size_t rule_mark = urdos_der_out_mark(out);
        size_t operators_mark;
        size_t o;

        urdos_der_out_bits(out, CONTEXT(2u), rule->ppr_flags);
        operators_mark = urdos_der_out_mark(out);
        if (rule->allowed_operators == NULL && rule->allowed_operators_count > 0u) {
            urdos_der_out_refuse(out);
            return false;
        }
        for (o = rule->allowed_operators_count; o > 0u; o--) {
            put_operator(out, &rule->allowed_operators[o - 1u]);
        }
        urdos_der_out_head(out, CONTEXT_CONSTRUCTED(1u), operators_mark);
        urdos_der_out_bits(out, CONTEXT(0u), rule->ppr_ids);
        urdos_der_out_head(out, SEQUENCE, rule_mark);
    }
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0u), table);
    put_function(out, URDOS_ES10_GET_RAT, mark);
    return good(out);
}

bool urdos_es10_rat_response_stored(urdos_der_out *out, const uint8_t *rules, size_t len)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (rules == NULL && len > 0u) {
        urdos_der_out_refuse(out);
        return false;
    }
    /* GetRatResponse ::= SEQUENCE { rat RulesAuthorisationTable }: the table's rules as they are stored, in rat [0]. */
    mark = urdos_der_out_mark(out);
    urdos_der_out_raw(out, rules, len);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0u), mark);
    put_function(out, URDOS_ES10_GET_RAT, mark);
    return good(out);
}

bool urdos_es10_memory_reset_response(urdos_der_out *out, urdos_es10_form form, const urdos_es10_memory_reset_results *results)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (results == NULL) {
        urdos_der_out_refuse(out);
        return false;
    }
    /*
     * EuiccMemoryResetResponse: resetResult alone in SGP.22 v2.7 clause 5.7.19; in SGP.32 v1.3 clause 5.9.5 resetEimResult
     * and resetImmediateEnableConfigResult may follow it, [0], [1] and [2].
     */
    mark = urdos_der_out_mark(out);
    if (results->has_iec_result) {
        if (!named(reset_iec_results, COUNT(reset_iec_results), form, (uint32_t)results->iec_result)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, CONTEXT(2u), (uint32_t)results->iec_result);
    }
    if (results->has_eim_result) {
        if (!named(reset_eim_results, COUNT(reset_eim_results), form, (uint32_t)results->eim_result)) {
            urdos_der_out_refuse(out);
        }
        urdos_der_out_unsigned(out, CONTEXT(1u), (uint32_t)results->eim_result);
    }
    if (!named(memory_reset_results, COUNT(memory_reset_results), form, (uint32_t)results->result)) {
        urdos_der_out_refuse(out);
    }
    urdos_der_out_unsigned(out, CONTEXT(0u), (uint32_t)results->result);
    put_function(out, EUICC_MEMORY_RESET(form), mark);
    return good(out);
}

/* A stored Certificate under the tag of its member: the SEQUENCE's content, and nothing else in what was handed in. */
static void put_certificate(urdos_der_out *out, urdos_der_tag tag, urdos_es10_octets certificate)
{
    urdos_der_item item;

    if (urdos_der_in_whole(certificate.data, certificate.length, SEQUENCE, &item) != URDOS_DER_FITS) {
        urdos_der_out_refuse(out);
        return;
    }
    urdos_der_out_value(out, tag, item.value, item.length);
}

bool urdos_es10_certs_response(urdos_der_out *out, urdos_es10_octets eum_certificate, urdos_es10_octets euicc_certificate)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    /*
     * GetCertsResponse ::= CHOICE { certs SEQUENCE { eumCertificate [5] Certificate, euiccCertificate [6] Certificate },
     * getCertsError INTEGER }: the alternatives are [0] and [1].
     */
    mark = urdos_der_out_mark(out);
    put_certificate(out, CONTEXT_CONSTRUCTED(6u), euicc_certificate);
    put_certificate(out, CONTEXT_CONSTRUCTED(5u), eum_certificate);
    urdos_der_out_head(out, CONTEXT_CONSTRUCTED(0u), mark);
    put_function(out, URDOS_ES10_GET_CERTS, mark);
    return good(out);
}

bool urdos_es10_certs_error_response(urdos_der_out *out, urdos_es10_certs_error error)
{
    size_t mark;

    if (out == NULL) {
        return false;
    }
    if (!named(certs_errors, COUNT(certs_errors), URDOS_ES10_SGP32, (uint32_t)error)) {
        urdos_der_out_refuse(out);
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, CONTEXT(1u), (uint32_t)error);
    put_function(out, URDOS_ES10_GET_CERTS, mark);
    return good(out);
}
