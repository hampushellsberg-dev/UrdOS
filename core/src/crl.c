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
 * UrdOS: certificate revocation lists (core/include/urdos/crl.h), SGP.22 v3.1 clauses 4.6 and 5.7.13, read with the
 * tree's DER walker and verified through urdos/rsp_pki.h.
 *
 * A CRL is RFC 5280 clause 5.1's CertificateList with the extensions of SGP.22 v3.1 Table 17: authorityKeyIdentifier
 * (critical), cRLNumber, issuingDistributionPoint (critical) with a distributionPoint; deltaCRLIndicator and
 * freshestCRL are not used (clause 4.6: "The CRL MAY have additional extensions except deltaCRLIndicator and
 * freshestCRL"). The card does not track CRL numbers ("As the number of SubCAs is unpredictable, the eUICC is not
 * expected to track CRL numbers", clause 5.7.13).
 *
 * At the end, LoadCRL of SGP.22 v2.7 (clause 5.7.12): a CRL of that version's Table 17 loaded through
 * ES10b, which does keep CRL numbers (per CI key) and the revoked certificates.
 */
#include <string.h>

#include "urdos/crl.h"
#include "urdos/der_out.h"

#define TAG_BOOLEAN URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 1u)
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 2u)
#define TAG_BIT_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u)
#define TAG_OCTET_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u)
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 6u)
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u)
#define TAG_UTC_TIME URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 23u)
#define TAG_GENERALIZED_TIME URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 24u)
/* RFC 5280 clause 5.1: crlExtensions [0] EXPLICIT; clause 5.2.5 and 4.2.1.13: distributionPoint [0], fullName [0]. */
#define TAG_CONTEXT0_CONSTRUCTED URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)
/* IssuingDistributionPoint's flags (RFC 5280 clause 5.2.5, implicit tags): [1] user, [2] CA, [3] reasons, [4] indirect, [5] attribute. */
#define TAG_ONLY_USER URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)
#define TAG_ONLY_CA URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u)
#define TAG_SOME_REASONS URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u)
#define TAG_INDIRECT URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u)
#define TAG_ONLY_ATTRIBUTE URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u)
/* RFC 5280 clause 4.2.1.1: keyIdentifier [0] of AuthorityKeyIdentifier. */
#define TAG_KEY_IDENTIFIER URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)

/* RFC 5280 clause 4.2.1: id-ce { 2 5 29 }, and the CRL extensions of clauses 5.2 and 5.3 by their arc. */
static const uint8_t ID_CE[] = { 0x55, 0x1D };
#define CE_CRL_NUMBER 20u
#define CE_REASON_CODE 21u
#define CE_INVALIDITY_DATE 24u
#define CE_CERTIFICATE_ISSUER 29u
#define CE_DELTA_CRL 27u
#define CE_ISSUING_POINT 28u
#define CE_AUTHORITY_KEY_ID 35u
#define CE_FRESHEST_CRL 46u
/* SGP.22 v3.1 clause 4.5.2.1.1: ecdsa-with-SHA256 { 1 2 840 10045 4 3 2 }, its parameters omitted. */
static const uint8_t ECDSA_WITH_SHA256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };

/* What a CRL holds, each part pointing into its octets. */
typedef struct {
    urdos_der_item tbs;
    urdos_der_item issuer;
    urdos_der_item revoked; /* the SEQUENCE OF, or zero */
    urdos_der_item signature;
    urdos_rsp_span authority_key_id;
    urdos_rsp_span points; /* fullName's GeneralNames of the issuingDistributionPoint, contents octets */
    uint64_t this_update;
    uint64_t next_update;
    bool has_next;
    bool has_idp;
    bool only_user;
    bool only_ca;
    bool only_attribute;
    bool other_scope;  /* indirectCRL TRUE, onlySomeReasons there, or the name relative to the CRL issuer */
    bool delta;        /* deltaCRLIndicator or freshestCRL */
    bool unknown_critical;
} crl;

static bool next(const urdos_der_item *in, size_t *at, urdos_der_item *item)
{
    return urdos_der_in_next(in->value, in->length, at, item) == URDOS_DER_IN_ITEM;
}

static unsigned digits(const uint8_t *p, size_t n, bool *ok)
{
    unsigned value = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            *ok = false;
            return 0u;
        }
        value = value * 10u + (unsigned)(p[i] - '0');
    }
    return value;
}

bool urdos_crl_time(urdos_rsp_span time, uint64_t *out)
{
    urdos_der_item item;
    size_t at = 0u;
    const uint8_t *p;
    unsigned year;
    unsigned month;
    unsigned day;
    unsigned hour;
    unsigned minute;
    unsigned second;
    bool ok = true;

    if (time.data == NULL || out == NULL || urdos_der_in_next(time.data, time.len, &at, &item) != URDOS_DER_IN_ITEM || at != time.len) {
        return false;
    }
    p = item.value;
    if (item.tag == TAG_UTC_TIME && item.length == 13u && p[12] == 'Z') {
        year = digits(p, 2u, &ok);
        /* RFC 5280 clause 4.1.2.5.1: "Where YY is greater than or equal to 50, the year SHALL be interpreted as 19YY". */
        year += (year >= 50u) ? 1900u : 2000u;
        p += 2;
    } else if (item.tag == TAG_GENERALIZED_TIME && item.length == 15u && p[14] == 'Z') {
        year = digits(p, 4u, &ok);
        p += 4;
    } else {
        return false;
    }
    month = digits(p, 2u, &ok);
    day = digits(p + 2, 2u, &ok);
    hour = digits(p + 4, 2u, &ok);
    minute = digits(p + 6, 2u, &ok);
    second = digits(p + 8, 2u, &ok);
    if (!ok || month < 1u || month > 12u || day < 1u || day > 31u || hour > 23u || minute > 59u || second > 59u) {
        return false;
    }
    *out = ((((((uint64_t)year * 100u + month) * 100u + day) * 100u + hour) * 100u + minute) * 100u) + second;
    return true;
}

static bool time_of(const urdos_der_item *item, uint64_t *out)
{
    urdos_rsp_span span = { item->whole, item->whole_length };

    return urdos_crl_time(span, out);
}

static bool is_time(const urdos_der_item *item)
{
    return item->tag == TAG_UTC_TIME || item->tag == TAG_GENERALIZED_TIME;
}

/* RFC 5280 clause 5.2.5: IssuingDistributionPoint, with the BOOLEANs DEFAULT FALSE left out when false. */
static bool issuing_point(const urdos_der_item *value, crl *c)
{
    urdos_der_item sequence;
    urdos_der_item member;
    urdos_der_item name;
    size_t at = 0u;
    size_t in = 0u;
    urdos_der_in_status status;

    if (urdos_der_in_next(value->value, value->length, &at, &sequence) != URDOS_DER_IN_ITEM || sequence.tag != TAG_SEQUENCE ||
        at != value->length) {
        return false;
    }
    at = 0u;
    c->has_idp = true;
    while ((status = urdos_der_in_next(sequence.value, sequence.length, &at, &member)) == URDOS_DER_IN_ITEM) {
        bool flag = member.length == 1u && member.value[0] != 0x00u;

        if (member.tag == TAG_CONTEXT0_CONSTRUCTED) {
            /* DistributionPointName: fullName [0] GeneralNames, or nameRelativeToCRLIssuer [1], "not used in this specification" (clause 4.5.2.1.2). */
            in = 0u;
            if (urdos_der_in_next(member.value, member.length, &in, &name) != URDOS_DER_IN_ITEM || in != member.length) {
                return false;
            }
            if (name.tag == TAG_CONTEXT0_CONSTRUCTED) {
                c->points.data = name.value;
                c->points.len = name.length;
            } else {
                c->other_scope = true;
            }
        } else if (member.tag == TAG_ONLY_USER) {
            c->only_user = flag;
        } else if (member.tag == TAG_ONLY_CA) {
            c->only_ca = flag;
        } else if (member.tag == TAG_SOME_REASONS) {
            c->other_scope = true;
        } else if (member.tag == TAG_INDIRECT) {
            c->other_scope = c->other_scope || flag;
        } else if (member.tag == TAG_ONLY_ATTRIBUTE) {
            c->only_attribute = flag;
        } else {
            return false;
        }
    }
    return status == URDOS_DER_IN_END;
}

/* RFC 5280 clause 4.2.1.1, the keyIdentifier of an AuthorityKeyIdentifier. */
static bool authority_key_id(const urdos_der_item *value, urdos_rsp_span *out)
{
    urdos_der_item sequence;
    urdos_der_item member;
    size_t at = 0u;
    urdos_der_in_status status;

    if (urdos_der_in_next(value->value, value->length, &at, &sequence) != URDOS_DER_IN_ITEM || sequence.tag != TAG_SEQUENCE) {
        return false;
    }
    at = 0u;
    while ((status = urdos_der_in_next(sequence.value, sequence.length, &at, &member)) == URDOS_DER_IN_ITEM) {
        if (member.tag == TAG_KEY_IDENTIFIER) {
            out->data = member.value;
            out->len = member.length;
        }
    }
    return status == URDOS_DER_IN_END;
}

/* One Extension (RFC 5280 clause 4.1): its arc under id-ce (0 for another arc), whether critical, and extnValue's OCTET STRING. */
static bool extension(const urdos_der_item *item, uint8_t *arc, bool *critical, urdos_der_item *value)
{
    urdos_der_item member;
    size_t at = 0u;

    *arc = 0u;
    *critical = false;
    if (item->tag != TAG_SEQUENCE || !next(item, &at, &member) || member.tag != TAG_OID) {
        return false;
    }
    if (member.length == sizeof(ID_CE) + 1u && memcmp(member.value, ID_CE, sizeof(ID_CE)) == 0) {
        *arc = member.value[sizeof(ID_CE)];
    }
    if (!next(item, &at, &member)) {
        return false;
    }
    if (member.tag == TAG_BOOLEAN) {
        if (member.length != 1u) {
            return false;
        }
        *critical = member.value[0] != 0x00u;
        if (!next(item, &at, &member)) {
            return false;
        }
    }
    *value = member;
    return member.tag == TAG_OCTET_STRING && at == item->length;
}

static bool crl_extensions(const urdos_der_item *list, crl *c)
{
    urdos_der_item sequence;
    urdos_der_item item;
    urdos_der_item value;
    size_t at = 0u;
    urdos_der_in_status status;
    uint8_t arc;
    bool critical;

    if (!next(list, &at, &sequence) || sequence.tag != TAG_SEQUENCE || at != list->length) {
        return false;
    }
    at = 0u;
    while ((status = urdos_der_in_next(sequence.value, sequence.length, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (!extension(&item, &arc, &critical, &value)) {
            return false;
        }
        if (arc == CE_AUTHORITY_KEY_ID) {
            if (!authority_key_id(&value, &c->authority_key_id)) {
                return false;
            }
        } else if (arc == CE_ISSUING_POINT) {
            if (!issuing_point(&value, c)) {
                return false;
            }
        } else if (arc == CE_DELTA_CRL || arc == CE_FRESHEST_CRL) {
            c->delta = true;
        } else if (arc != CE_CRL_NUMBER && critical) {
            /* RFC 5280 clause 5.2: a critical extension that is not processed keeps the CRL from saying anything. */
            c->unknown_critical = true;
        }
    }
    return status == URDOS_DER_IN_END;
}

/* RFC 5280 clause 5.1, as SGP.22 v3.1 Table 17 has it: version 2, the one signature algorithm, nextUpdate there. */
static bool crl_read(urdos_rsp_span octets, crl *c)
{
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_item algorithm;
    size_t at = 0u;
    size_t in = 0u;

    memset(c, 0, sizeof(*c));
    if (octets.data == NULL || urdos_der_in_whole(octets.data, octets.len, TAG_SEQUENCE, &whole) != URDOS_DER_FITS ||
        !next(&whole, &at, &c->tbs) || c->tbs.tag != TAG_SEQUENCE || !next(&whole, &at, &algorithm) || algorithm.tag != TAG_SEQUENCE ||
        !next(&whole, &at, &c->signature) || c->signature.tag != TAG_BIT_STRING || at != whole.length ||
        algorithm.length != sizeof(ECDSA_WITH_SHA256) || memcmp(algorithm.value, ECDSA_WITH_SHA256, sizeof(ECDSA_WITH_SHA256)) != 0) {
        return false;
    }
    /* "Version SHALL be 2" (Table 17): v2(1). */
    if (!next(&c->tbs, &in, &item) || item.tag != TAG_INTEGER || item.length != 1u || item.value[0] != 0x01u) {
        return false;
    }
    /* "The algorithm identifier value and parameters values SHALL be the same as the one of the field 'signatureAlgorithm'". */
    if (!next(&c->tbs, &in, &item) || item.whole_length != algorithm.whole_length || memcmp(item.whole, algorithm.whole, algorithm.whole_length) != 0) {
        return false;
    }
    if (!next(&c->tbs, &in, &c->issuer) || c->issuer.tag != TAG_SEQUENCE || !next(&c->tbs, &in, &item) || !time_of(&item, &c->this_update)) {
        return false;
    }
    while (in < c->tbs.length) {
        if (!next(&c->tbs, &in, &item)) {
            return false;
        }
        if (is_time(&item) && !c->has_next && c->revoked.tag == 0u) {
            if (!time_of(&item, &c->next_update)) {
                return false;
            }
            c->has_next = true;
        } else if (item.tag == TAG_SEQUENCE && c->revoked.tag == 0u) {
            c->revoked = item;
        } else if (item.tag == TAG_CONTEXT0_CONSTRUCTED && in == c->tbs.length) {
            if (!crl_extensions(&item, c)) {
                return false;
            }
        } else {
            return false;
        }
    }
    /* RFC 5280 clause 5.1.2.5: "Conforming CRL issuers MUST include the nextUpdate field in all CRLs"; Table 17 has it too. */
    return c->has_next;
}

/* Whether a serial number is in the list: revokedCertificates' entries, each { userCertificate, revocationDate, crlEntryExtensions }. */
static bool listed(const crl *c, urdos_rsp_span serial, bool *bad)
{
    urdos_der_item entry;
    urdos_der_item member;
    size_t at = 0u;
    urdos_der_in_status status;
    bool found = false;

    if (c->revoked.tag == 0u) {
        return false;
    }
    while ((status = urdos_der_in_next(c->revoked.value, c->revoked.length, &at, &entry)) == URDOS_DER_IN_ITEM) {
        size_t in = 0u;

        if (entry.tag != TAG_SEQUENCE || !next(&entry, &in, &member) || member.tag != TAG_INTEGER) {
            *bad = true;
            return false;
        }
        if (member.length == serial.len && memcmp(member.value, serial.data, serial.len) == 0) {
            found = true;
        }
        if (!next(&entry, &in, &member) || !is_time(&member)) {
            *bad = true;
            return false;
        }
        /*
         * crlEntryExtensions: the reason code (RFC 5280 clause 5.3.1) is the one Table 18 has; "A version 3 RSP entity
         * SHALL ignore a Certificate Expiration Date extension". Not one of them critical is processed: a critical one
         * leaves the entry unread, and the CRL with it.
         */
        if (in < entry.length) {
            urdos_der_item list;
            urdos_der_item item;
            urdos_der_item value;
            size_t e = 0u;
            uint8_t arc;
            bool critical;

            if (!next(&entry, &in, &list) || list.tag != TAG_SEQUENCE || in != entry.length) {
                *bad = true;
                return false;
            }
            while (urdos_der_in_next(list.value, list.length, &e, &item) == URDOS_DER_IN_ITEM) {
                if (!extension(&item, &arc, &critical, &value) || critical) {
                    *bad = true;
                    return false;
                }
            }
            if (e != list.length) {
                *bad = true;
                return false;
            }
        }
    }
    if (status != URDOS_DER_IN_END) {
        *bad = true;
    }
    return found;
}

/*
 * RFC 5280 clause 6.3.3 (b)(2)(i), as SGP.22 v3.1 clause 5.7.13 has it: "contains a matching distribution point name
 * in its issuingDistributionPoint (IDP) extension". The certificate's cRLDistributionPoints is a SEQUENCE OF
 * DistributionPoint, each with distributionPoint [0] { fullName [0] GeneralNames }; a GeneralName matches when it is
 * the same value.
 */
static bool in_scope(urdos_rsp_span points, urdos_rsp_span idp_names)
{
    urdos_der_item list;
    urdos_der_item point;
    size_t at = 0u;

    if (points.data == NULL || idp_names.data == NULL || urdos_der_in_whole(points.data, points.len, TAG_SEQUENCE, &list) != URDOS_DER_FITS) {
        return false;
    }
    while (urdos_der_in_next(list.value, list.length, &at, &point) == URDOS_DER_IN_ITEM) {
        urdos_der_item member;
        urdos_der_item name;
        urdos_der_item general;
        size_t in = 0u;
        size_t n = 0u;

        if (point.tag != TAG_SEQUENCE || !next(&point, &in, &member) || member.tag != TAG_CONTEXT0_CONSTRUCTED || !next(&member, &n, &name) ||
            name.tag != TAG_CONTEXT0_CONSTRUCTED) {
            continue;
        }
        n = 0u;
        while (urdos_der_in_next(name.value, name.length, &n, &general) == URDOS_DER_IN_ITEM) {
            urdos_der_item theirs;
            size_t t = 0u;

            while (urdos_der_in_next(idp_names.data, idp_names.len, &t, &theirs) == URDOS_DER_IN_ITEM) {
                if (theirs.whole_length == general.whole_length && memcmp(theirs.whole, general.whole, general.whole_length) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

static bool same_span(urdos_rsp_span a, const uint8_t *b, size_t b_len)
{
    return a.data != NULL && b != NULL && a.len == b_len && a.len != 0u && memcmp(a.data, b, b_len) == 0;
}

urdos_crl_result urdos_crl_staple_check(const urdos_rsp_span *chain, size_t chain_count, const urdos_rsp_span *crls, size_t crl_count,
                                        const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_crl_times *times)
{
    urdos_rsp_fields fields[1u + URDOS_RSP_CHAIN_OTHERS_MAX];
    crl lists[URDOS_CRL_MAX];
    /* Which certificate of the chain signed each CRL; chain_count when a CI key the card holds did. */
    size_t signer[URDOS_CRL_MAX];
    uint64_t low;
    uint64_t high = UINT64_MAX;
    uint64_t t;
    size_t i;
    size_t j;

    if (chain == NULL || chain_count == 0u || chain_count > 1u + URDOS_RSP_CHAIN_OTHERS_MAX || times == NULL || (crls == NULL && crl_count != 0u) ||
        (trusted == NULL && trusted_count != 0u)) {
        return URDOS_CRL_UNDEFINED_ERROR;
    }
    times->ltr_raised = false;
    /* "Verify that the crlList data object is present. If not, the eUICC SHALL return a missingCrl error code." */
    if (crl_count == 0u) {
        return URDOS_CRL_MISSING_CRL;
    }
    if (crl_count > URDOS_CRL_MAX) {
        return URDOS_CRL_UNDEFINED_ERROR;
    }
    for (i = 0u; i < chain_count; i++) {
        if (!urdos_rsp_certificate_fields(chain[i], &fields[i])) {
            return URDOS_CRL_UNDEFINED_ERROR;
        }
    }
    /* "Verify the signature of each CRL in the list ... using the Public Key identified in its authorityKeyIdentifier extension". */
    for (i = 0u; i < crl_count; i++) {
        urdos_rsp_public_key key;
        bool have = false;

        if (!crl_read(crls[i], &lists[i]) || lists[i].authority_key_id.data == NULL) {
            return URDOS_CRL_INVALID_CRL_SIGNATURE;
        }
        signer[i] = chain_count;
        for (j = 0u; j < chain_count && !have; j++) {
            if (same_span(lists[i].authority_key_id, fields[j].subject_key_id.data, fields[j].subject_key_id.len) &&
                urdos_rsp_certificate_key(chain[j], &key) == URDOS_RSP_OK) {
                signer[i] = j;
                have = true;
            }
        }
        for (j = 0u; j < trusted_count && !have; j++) {
            if (same_span(lists[i].authority_key_id, trusted[j].key_id, trusted[j].key_id_len)) {
                key = trusted[j].key;
                have = true;
            }
        }
        if (!have || urdos_rsp_der_signature_verify(&key, lists[i].tbs.whole, lists[i].tbs.whole_length, lists[i].signature.whole,
                                                    lists[i].signature.whole_length) != URDOS_RSP_OK) {
            return URDOS_CRL_INVALID_CRL_SIGNATURE;
        }
    }
    /*
     * Clause 4.6.3.1: "Both CRLs signed by an eSIM CA RootCA and those signed by an eSIM CA SubCA SHALL be taken into
     * account. Once the signature of such a CRL has been verified by the eUICC and 'tbsCertList.thisUpdate' is higher
     * than LTR, LTR SHALL be updated", before and whatever the time checks say.
     */
    for (i = 0u; i < crl_count; i++) {
        bool of_ca = signer[i] == chain_count || fields[signer[i]].ci_subca;

        if (of_ca && lists[i].this_update > times->ltr) {
            times->ltr = lists[i].this_update;
            times->ltr_raised = true;
        }
    }
    /* Clause 4.6.3.2: TWL the highest of thisUpdate, notBefore and LTR; TWH the lowest of nextUpdate and notAfter. */
    low = times->ltr;
    for (i = 0u; i < crl_count; i++) {
        low = (lists[i].this_update > low) ? lists[i].this_update : low;
        high = (lists[i].next_update < high) ? lists[i].next_update : high;
    }
    for (i = 0u; i < chain_count; i++) {
        if (!urdos_crl_time(fields[i].not_before, &t)) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_TIME;
        }
        low = (t > low) ? t : low;
        if (!urdos_crl_time(fields[i].not_after, &t)) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_TIME;
        }
        high = (t < high) ? t : high;
    }
    times->window_low = low;
    times->window_high = high;
    if (high < low) {
        return URDOS_CRL_INVALID_CERT_OR_CRL_TIME;
    }
    /* "For each Certificate in the chain that contains a cRLDistributionPoints extension". */
    for (i = 0u; i < chain_count; i++) {
        const crl *c = NULL;
        bool bad = false;

        if (fields[i].crl_points.data == NULL) {
            continue;
        }
        /* "the same issuer, same authority key identifier ... and ... a matching distribution point name". */
        for (j = 0u; j < crl_count && c == NULL; j++) {
            if (lists[j].issuer.whole_length == fields[i].issuer.len && memcmp(lists[j].issuer.whole, fields[i].issuer.data, fields[i].issuer.len) == 0 &&
                same_span(lists[j].authority_key_id, fields[i].authority_key_id.data, fields[i].authority_key_id.len) &&
                in_scope(fields[i].crl_points, lists[j].points)) {
                c = &lists[j];
                break;
            }
        }
        if (c == NULL) {
            return URDOS_CRL_MISSING_CRL;
        }
        if ((c->only_user && fields[i].ca) || (c->only_ca && !fields[i].ca) || c->only_attribute || c->delta || c->other_scope ||
            c->unknown_critical) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_CONFIGURATION;
        }
        /* "Verify that the keyUsage extension in the CRL issuer's Certificate contains the cRLSign indicator": a RootCA's has it by Table 10. */
        if (signer[j] < chain_count && !fields[signer[j]].crl_sign) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_CONFIGURATION;
        }
        if (listed(c, fields[i].serial, &bad)) {
            return URDOS_CRL_REVOKED_CERT;
        }
        if (bad) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_CONFIGURATION;
        }
    }
    return URDOS_CRL_OK;
}

bool urdos_crl_window_holds(urdos_rsp_span certificate, uint64_t window_low, uint64_t window_high)
{
    urdos_rsp_fields fields;
    uint64_t before;
    uint64_t after;

    if (!urdos_rsp_certificate_fields(certificate, &fields) || !urdos_crl_time(fields.not_before, &before) || !urdos_crl_time(fields.not_after, &after)) {
        return false;
    }
    window_low = (before > window_low) ? before : window_low;
    window_high = (after < window_high) ? after : window_high;
    return window_high >= window_low;
}

urdos_crl_result urdos_crl_time_check(const urdos_rsp_span *chain, size_t chain_count, urdos_crl_times *times)
{
    urdos_rsp_fields fields;
    uint64_t low;
    uint64_t high = UINT64_MAX;
    uint64_t t;
    size_t i;

    if (chain == NULL || chain_count == 0u || times == NULL) {
        return URDOS_CRL_UNDEFINED_ERROR;
    }
    times->ltr_raised = false;
    low = times->ltr;
    for (i = 0u; i < chain_count; i++) {
        if (!urdos_rsp_certificate_fields(chain[i], &fields)) {
            return URDOS_CRL_UNDEFINED_ERROR;
        }
        if (!urdos_crl_time(fields.not_before, &t)) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_TIME;
        }
        low = (t > low) ? t : low;
        if (!urdos_crl_time(fields.not_after, &t)) {
            return URDOS_CRL_INVALID_CERT_OR_CRL_TIME;
        }
        high = (t < high) ? t : high;
    }
    times->window_low = low;
    times->window_high = high;
    return (high < low) ? URDOS_CRL_INVALID_CERT_OR_CRL_TIME : URDOS_CRL_OK;
}

/*
 * ---- LoadCRL of SGP.22 v2.7 (clause 5.7.12) and what it keeps (clauses 4.6, 4.6.3) ----
 *
 * A CRL of v2.7 Table 17 is read apart from v3.1's (crl_read above) because the two tables differ: the Authority Key
 * Identifier is not critical, every entry carries the critical id-rsp-expDate of Table 18 that the card keeps, a CRL
 * may come in segments (clause 4.6.1, the two extensions of clause 4.6.2) and may be a delta CRL (Table 17: "Delta
 * CRL MAY be used by a GSMA CI").
 */

/* SGP.22 v2.7 clause 2.4a.1.0 (page 36): id-rspExt { id-rsp-cert-objects 0 } = { 2 23 146 1 2 0 }; clause 4.6.2's arcs. */
static const uint8_t ID_RSP_EXT[] = { 0x67, 0x81, 0x12, 0x01, 0x02, 0x00 };
#define RSP_EXP_DATE 1u
#define RSP_TOTAL_PARTIAL 2u
#define RSP_PARTIAL 3u
#define TAG_ENUMERATED URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 10u)
/* RFC 5280 clause 5.3.1: CRLReason; value 7 is not used; removeFromCRL (8) "may only appear in delta CRLs". */
#define REASON_REMOVE_FROM_CRL 8u
#define REASON_LAST 10u
#define REASON_UNUSED 7u

/* What a CRL of v2.7 holds, each part pointing into its octets. A number is its magnitude: the content without a leading zero. */
typedef struct {
    urdos_der_item tbs;
    urdos_der_item revoked; /* the SEQUENCE OF, or zero */
    urdos_der_item signature;
    urdos_rsp_span authority_key_id;
    urdos_rsp_span number;
    urdos_rsp_span base;
    uint64_t this_update;
    uint32_t total; /* id-rsp-totalPartialCrlNumber; 0: the CRL is not segmented */
    uint32_t part;  /* id-rsp-partialCrlNumber */
    bool has_number;
    bool delta;
    bool bad; /* read far enough for its signature, and not as Table 17 has it */
} crl27;

/* An INTEGER (0..MAX) as its magnitude, at most `most` octets; false for a negative one, one not DER, or a longer one. */
static bool magnitude(const urdos_der_item *item, size_t most, urdos_rsp_span *out)
{
    const uint8_t *p = item->value;
    size_t n = item->length;

    if (item->tag != TAG_INTEGER || n == 0u || (p[0] & 0x80u) != 0u || (n > 1u && p[0] == 0x00u && (p[1] & 0x80u) == 0u)) {
        return false;
    }
    if (p[0] == 0x00u) {
        p++;
        n--;
    }
    if (n > most) {
        return false;
    }
    out->data = p;
    out->len = n;
    return true;
}

/* A small INTEGER of clause 4.6.2 (TotalPartialCrlNumber, PartialCrlNumber), held in extnValue's OCTET STRING. */
static bool small_number(const urdos_der_item *value, uint32_t *out)
{
    urdos_der_item item;
    urdos_rsp_span m;
    size_t i;

    if (urdos_der_in_whole(value->value, value->length, TAG_INTEGER, &item) != URDOS_DER_FITS || !magnitude(&item, 4u, &m)) {
        return false;
    }
    *out = 0u;
    for (i = 0u; i < m.len; i++) {
        *out = (*out << 8) | m.data[i];
    }
    return true;
}

/* -1, 0, 1: one magnitude against another. */
static int compare(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    int c;

    if (a_len != b_len) {
        return (a_len < b_len) ? -1 : 1;
    }
    c = (a_len == 0u) ? 0 : memcmp(a, b, a_len);
    return (c < 0) ? -1 : (c > 0) ? 1 : 0;
}

/* The arc of an extension's identifier under id-rspExt, 0 for any other. */
static uint8_t rsp_arc(const urdos_der_item *extension_item)
{
    urdos_der_item oid;
    size_t at = 0u;

    if (!next(extension_item, &at, &oid) || oid.tag != TAG_OID || oid.length != sizeof(ID_RSP_EXT) + 1u ||
        memcmp(oid.value, ID_RSP_EXT, sizeof(ID_RSP_EXT)) != 0) {
        return 0u;
    }
    return oid.value[sizeof(ID_RSP_EXT)];
}

/* crlExtensions of Table 17: which are there, as the table gives them. */
static bool crl27_extensions(const urdos_der_item *list, crl27 *c)
{
    urdos_der_item sequence;
    urdos_der_item item;
    urdos_der_item value;
    urdos_der_item member;
    size_t at = 0u;
    urdos_der_in_status status;
    uint8_t arc;
    bool critical;
    bool has_idp = false;
    bool freshest = false;

    if (!next(list, &at, &sequence) || sequence.tag != TAG_SEQUENCE || at != list->length) {
        return false;
    }
    at = 0u;
    while ((status = urdos_der_in_next(sequence.value, sequence.length, &at, &item)) == URDOS_DER_IN_ITEM) {
        uint8_t rsp;

        if (!extension(&item, &arc, &critical, &value)) {
            return false;
        }
        rsp = rsp_arc(&item);
        if (arc == CE_AUTHORITY_KEY_ID) {
            /* "critical = false"; the key identifier is still what names the key (the signature comes first). */
            if (!authority_key_id(&value, &c->authority_key_id)) {
                return false;
            }
            c->bad = c->bad || critical;
        } else if (arc == CE_CRL_NUMBER) {
            c->has_number = !critical && urdos_der_in_whole(value.value, value.length, TAG_INTEGER, &member) == URDOS_DER_FITS &&
                            magnitude(&member, URDOS_CRL_NUMBER_MAX, &c->number);
            c->bad = c->bad || !c->has_number;
        } else if (arc == CE_ISSUING_POINT) {
            /* "critical = true", distributionPoint [0] there; "Others fields ... MAY be absent or set to false". */
            crl scope;

            memset(&scope, 0, sizeof(scope));
            has_idp = true;
            if (!critical || !issuing_point(&value, &scope) || scope.points.data == NULL || scope.only_user || scope.only_ca ||
                scope.only_attribute || scope.other_scope) {
                c->bad = true;
            }
        } else if (arc == CE_DELTA_CRL) {
            /* RFC 5280 clause 5.2.4: critical, BaseCRLNumber. */
            c->delta = true;
            if (!critical || urdos_der_in_whole(value.value, value.length, TAG_INTEGER, &member) != URDOS_DER_FITS ||
                !magnitude(&member, URDOS_CRL_NUMBER_MAX, &c->base)) {
                c->bad = true;
            }
        } else if (arc == CE_FRESHEST_CRL) {
            /* RFC 5280 clause 5.2.6: non-critical, and it "MUST NOT appear in delta CRLs". */
            freshest = true;
            c->bad = c->bad || critical;
        } else if (rsp == RSP_TOTAL_PARTIAL || rsp == RSP_PARTIAL) {
            uint32_t n = 0u;

            /* "critical = false"; a number of parts or a part, from 1. */
            if (critical || !small_number(&value, &n) || n == 0u) {
                c->bad = true;
            } else if (rsp == RSP_TOTAL_PARTIAL) {
                c->total = n;
            } else {
                c->part = n;
            }
        } else if (critical) {
            /* RFC 5280 clause 5.2: a critical extension that is not processed. */
            c->bad = true;
        }
    }
    if (status != URDOS_DER_IN_END) {
        return false;
    }
    /* "This extension SHALL be set jointly with 'id-rsp-totalPartialCrlNumber'", a part of the total. */
    if (!c->has_number || !has_idp || (c->total == 0u) != (c->part == 0u) || c->part > c->total || (freshest && c->delta)) {
        c->bad = true;
    }
    return true;
}

/*
 * The members of a CertificateList (RFC 5280 clause 5.1) as v2.7 Table 17 has them. False when they cannot be read
 * as far as the signature: tbsCertList, signatureAlgorithm and signatureValue, and the members of tbsCertList. What
 * is there and not as the table has it sets `bad`.
 */
static bool crl27_read(urdos_rsp_span members, crl27 *c)
{
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_item algorithm;
    size_t at = 0u;
    size_t in = 0u;
    bool has_next = false;
    bool has_extensions = false;
    uint64_t t;

    memset(c, 0, sizeof(*c));
    if (members.data == NULL) {
        return false;
    }
    whole.value = members.data;
    whole.length = (uint32_t)members.len;
    if (members.len > UINT32_MAX || !next(&whole, &at, &c->tbs) || c->tbs.tag != TAG_SEQUENCE || !next(&whole, &at, &algorithm) ||
        algorithm.tag != TAG_SEQUENCE || !next(&whole, &at, &c->signature) || c->signature.tag != TAG_BIT_STRING || at != whole.length) {
        return false;
    }
    /* Clause 4.5.2.1.1: ecdsa-with-SHA256, its parameters omitted. */
    c->bad = algorithm.length != sizeof(ECDSA_WITH_SHA256) || memcmp(algorithm.value, ECDSA_WITH_SHA256, sizeof(ECDSA_WITH_SHA256)) != 0;
    /* "Version SHALL be 2": v2(1). */
    if (!next(&c->tbs, &in, &item) || item.tag != TAG_INTEGER) {
        return false;
    }
    c->bad = c->bad || item.length != 1u || item.value[0] != 0x01u;
    /* "The algorithm identifier value and parameters values SHALL be the same as the one of the field 'signatureAlgorithm'". */
    if (!next(&c->tbs, &in, &item) || item.tag != TAG_SEQUENCE) {
        return false;
    }
    c->bad = c->bad || item.whole_length != algorithm.whole_length || memcmp(item.whole, algorithm.whole, algorithm.whole_length) != 0;
    if (!next(&c->tbs, &in, &item) || item.tag != TAG_SEQUENCE || !next(&c->tbs, &in, &item) || !is_time(&item)) {
        return false;
    }
    if (!time_of(&item, &c->this_update)) {
        c->bad = true;
    }
    while (in < c->tbs.length) {
        if (!next(&c->tbs, &in, &item)) {
            return false;
        }
        if (is_time(&item) && !has_next && c->revoked.tag == 0u && !has_extensions) {
            has_next = true;
            c->bad = c->bad || !time_of(&item, &t);
        } else if (item.tag == TAG_SEQUENCE && c->revoked.tag == 0u && !has_extensions) {
            c->revoked = item;
        } else if (item.tag == TAG_CONTEXT0_CONSTRUCTED && in == c->tbs.length) {
            has_extensions = true;
            if (!crl27_extensions(&item, c)) {
                return false;
            }
        } else {
            return false;
        }
    }
    /* Table 17: nextUpdate and crlExtensions (the Authority Key Identifier, the CRL number, the issuing distribution point). */
    c->bad = c->bad || !has_next || !has_extensions;
    return true;
}

/* One revocation entry of Table 18: its serial number, its expiration date (0: none), whether it is removeFromCRL. */
typedef struct {
    urdos_rsp_span serial;
    uint64_t expiration;
    bool remove;
} entry27;

/* False for an entry that is not as Table 18 has it in this CRL (`segmented`: the expiration date may be left out, NOTE 1). */
static bool entry27_read(const urdos_der_item *entry, const crl27 *c, entry27 *e)
{
    urdos_der_item member;
    urdos_der_item list;
    urdos_der_item item;
    urdos_der_item value;
    urdos_der_item inner;
    size_t in = 0u;
    size_t at = 0u;
    uint8_t arc;
    bool critical;
    bool reason = false;
    urdos_der_in_status status;

    memset(e, 0, sizeof(*e));
    if (entry->tag != TAG_SEQUENCE || !next(entry, &in, &member) || !magnitude(&member, URDOS_CRL_NUMBER_MAX, &e->serial) || e->serial.len == 0u ||
        !next(entry, &in, &member) || !is_time(&member) || !time_of(&member, &e->expiration) || !next(entry, &in, &list) ||
        list.tag != TAG_SEQUENCE || in != entry->length) {
        return false;
    }
    e->expiration = 0u;
    while ((status = urdos_der_in_next(list.value, list.length, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (!extension(&item, &arc, &critical, &value)) {
            return false;
        }
        if (arc == CE_REASON_CODE) {
            /* "critical = false", a CRLReason of RFC 5280 clause 5.3.1, removeFromCRL in a delta CRL only. */
            if (critical || reason || urdos_der_in_whole(value.value, value.length, TAG_ENUMERATED, &inner) != URDOS_DER_FITS ||
                inner.length != 1u || inner.value[0] > REASON_LAST || inner.value[0] == REASON_UNUSED ||
                (inner.value[0] == REASON_REMOVE_FROM_CRL && !c->delta)) {
                return false;
            }
            reason = true;
            e->remove = inner.value[0] == REASON_REMOVE_FROM_CRL;
        } else if (rsp_arc(&item) == RSP_EXP_DATE) {
            /* "critical = true", ExpirationDate ::= Time. */
            urdos_rsp_span time = { value.value, value.length };

            if (!critical || e->expiration != 0u || !urdos_crl_time(time, &e->expiration)) {
                return false;
            }
        } else if (critical) {
            return false;
        }
    }
    /*
     * Table 18 has the reason code in every entry ("each revoked certificate SHALL have its own reason set", clause
     * 4.5.2.1.2), and the expiration date in the standard form of the CRL ("this extension MAY not be set in the
     * segmented form of the CRL. But this extension SHALL be set in the standard form").
     */
    return status == URDOS_DER_IN_END && reason && (e->expiration != 0u || c->total != 0u);
}

/* The record's parts (urdos/crl.h). */
#define S_USED 0u
#define S_ID_LEN 1u
#define S_ID 2u
#define S_HAS_NUMBER 22u
#define S_NUMBER_LEN 23u
#define S_NUMBER 24u
#define S_HAS_COMPLETE 44u
#define S_COMPLETE_LEN 45u
#define S_COMPLETE 46u
#define S_TOTAL 66u
#define S_PARTS 67u
#define E_STATE 0u
#define E_SERIAL_LEN 1u
#define E_SERIAL 2u
#define E_EXPIRATION 22u

#define STATES URDOS_CRL_KEPT_TIME
#define ENTRIES (URDOS_CRL_KEPT_TIME + URDOS_CRL_KEPT_CIS * URDOS_CRL_STATE_LEN)

static uint8_t *state_at(uint8_t *kept, size_t i)
{
    return &kept[STATES + i * URDOS_CRL_STATE_LEN];
}

static uint8_t *entry_at(uint8_t *kept, size_t i)
{
    return &kept[ENTRIES + i * URDOS_CRL_ENTRY_LEN];
}

uint64_t urdos_crl_kept_time(const uint8_t kept[URDOS_CRL_KEPT_LEN])
{
    uint64_t t = 0u;
    size_t i;

    for (i = 0u; kept != NULL && i < URDOS_CRL_KEPT_TIME; i++) {
        t = (t << 8) | kept[i];
    }
    return t;
}

void urdos_crl_kept_set_time(uint8_t kept[URDOS_CRL_KEPT_LEN], uint64_t time)
{
    size_t i;

    for (i = 0u; kept != NULL && i < URDOS_CRL_KEPT_TIME; i++) {
        kept[i] = (uint8_t)(time >> (8u * (URDOS_CRL_KEPT_TIME - 1u - i)));
    }
}

/* A record of all zero holds nothing: an entry is in use when it has a serial number (a positive one, RFC 5280 clause 4.1.2.2) and its state is. */
static bool entry_used(const uint8_t *kept, const uint8_t *e)
{
    return e[E_SERIAL_LEN] != 0u && e[E_SERIAL_LEN] <= URDOS_CRL_NUMBER_MAX && e[E_STATE] < URDOS_CRL_KEPT_CIS &&
           kept[STATES + e[E_STATE] * URDOS_CRL_STATE_LEN + S_USED] == 1u;
}

static uint64_t entry_expiration(const uint8_t *e)
{
    uint64_t t = 0u;
    size_t i;

    for (i = 0u; i < 8u; i++) {
        t = (t << 8) | e[E_EXPIRATION + i];
    }
    return t;
}

static bool part_done(const uint8_t *s, uint32_t part)
{
    return part >= 1u && part <= URDOS_CRL_PARTS_MAX && (s[S_PARTS + (part - 1u) / 8u] & (uint8_t)(1u << ((part - 1u) % 8u))) != 0u;
}

static void missing_parts(const uint8_t *s, urdos_crl_loaded *loaded)
{
    uint32_t p;

    loaded->missing_count = 0u;
    for (p = 1u; p <= s[S_TOTAL]; p++) {
        if (!part_done(s, p)) {
            loaded->missing[loaded->missing_count++] = (uint8_t)p;
        }
    }
}

/* The state of a CI key in the record, a new one when it has none; NULL when every state is another key's. */
static size_t state_of(uint8_t *kept, urdos_rsp_span key_id, bool *fresh)
{
    size_t i;
    size_t free_one = URDOS_CRL_KEPT_CIS;

    *fresh = false;
    for (i = 0u; i < URDOS_CRL_KEPT_CIS; i++) {
        const uint8_t *s = state_at(kept, i);

        if (s[S_USED] == 1u && s[S_ID_LEN] == key_id.len && memcmp(&s[S_ID], key_id.data, key_id.len) == 0) {
            return i;
        }
        if (s[S_USED] != 1u && free_one == URDOS_CRL_KEPT_CIS) {
            free_one = i;
        }
    }
    *fresh = free_one < URDOS_CRL_KEPT_CIS;
    return free_one;
}

urdos_crl_load_result urdos_crl_load(urdos_rsp_span crl_octets, const urdos_rsp_ci_key *trusted, size_t trusted_count, uint8_t kept[URDOS_CRL_KEPT_LEN],
                                     urdos_crl_loaded *loaded)
{
    crl27 c;
    const urdos_rsp_ci_key *key = NULL;
    uint8_t *s;
    urdos_der_item item;
    entry27 e;
    size_t slot;
    size_t at = 0u;
    size_t i;
    bool fresh;
    int order = 1;

    uint64_t ltr;

    if (kept == NULL || loaded == NULL || (trusted == NULL && trusted_count != 0u)) {
        return URDOS_CRL_LOAD_UNDEFINED_ERROR;
    }
    memset(loaded, 0, sizeof(*loaded));
    /*
     * "Verify the CRL signature using the PK.CI.ECDSA identified by the extension field 'Authority Key Identifier'; if
     * the key is unknown or if signature is invalid ... verificationKeyNotFound or invalidSignature." A CRL that cannot
     * be read as far as its Authority Key Identifier names no key and is answered invalidCRLFormat (E1b D11).
     */
    if (!crl27_read(crl_octets, &c)) {
        return URDOS_CRL_LOAD_INVALID_CRL_FORMAT;
    }
    for (i = 0u; i < trusted_count && key == NULL; i++) {
        if (same_span(c.authority_key_id, trusted[i].key_id, trusted[i].key_id_len)) {
            key = &trusted[i];
        }
    }
    if (key == NULL) {
        return URDOS_CRL_LOAD_VERIFICATION_KEY_NOT_FOUND;
    }
    if (urdos_rsp_der_signature_verify(&key->key, c.tbs.whole, c.tbs.whole_length, c.signature.whole, c.signature.whole_length) != URDOS_RSP_OK) {
        return URDOS_CRL_LOAD_INVALID_SIGNATURE;
    }
    /* "Verify CRL format is valid as defined in section 4.6. If not, ... invalidCRLFormat", the entries with it. */
    if (c.bad) {
        return URDOS_CRL_LOAD_INVALID_CRL_FORMAT;
    }
    while (c.revoked.tag != 0u && at < c.revoked.length) {
        if (!next(&c.revoked, &at, &item) || !entry27_read(&item, &c, &e)) {
            return URDOS_CRL_LOAD_INVALID_CRL_FORMAT;
        }
    }
    if (c.total > URDOS_CRL_PARTS_MAX) {
        return URDOS_CRL_LOAD_NOT_ENOUGH_MEMORY_SPACE;
    }
    slot = state_of(kept, c.authority_key_id, &fresh);
    if (slot == URDOS_CRL_KEPT_CIS) {
        return URDOS_CRL_LOAD_NOT_ENOUGH_MEMORY_SPACE;
    }
    s = state_at(kept, slot);
    /* "Compare the 'CRL Number' field value ... with that of the last successfully processed CRL on the eUICC", the CI's (E1b D12). */
    if (!fresh && s[S_HAS_NUMBER] == 1u) {
        order = compare(c.number.data, c.number.len, &s[S_NUMBER], s[S_NUMBER_LEN]);
    }
    if (order < 0) {
        return URDOS_CRL_LOAD_FRESHER_CRL_ALREADY_LOADED;
    }
    if (order == 0) {
        /* A complete CRL again: "loadCRLResponseOk, with an empty missing part indication" (no missingParts, E1b D13). */
        if (c.total == 0u) {
            return URDOS_CRL_LOAD_OK;
        }
        /* A segment again: "loadCRLResponseOk with missing parts indication". */
        if (s[S_TOTAL] == c.total && part_done(s, c.part)) {
            missing_parts(s, loaded);
            return URDOS_CRL_LOAD_OK;
        }
    }
    /* "If the provided CRL is a Delta CRL ...: verify that the CRL identified by the 'Base CRL Number' field has already been processed." */
    if (c.delta && (fresh || s[S_HAS_COMPLETE] != 1u || compare(c.base.data, c.base.len, &s[S_COMPLETE], s[S_COMPLETE_LEN]) > 0)) {
        return URDOS_CRL_LOAD_BASE_CRL_MISSING;
    }
    /* Step 1: "Update its internal time reference with the value indicated in the field 'thisUpdate'", never lowered (E1b D14). */
    ltr = urdos_crl_kept_time(kept);
    if (c.this_update > ltr) {
        ltr = c.this_update;
        urdos_crl_kept_set_time(kept, ltr);
        loaded->time_raised = true;
    }
    /* Step 2: "Remove Certificate entries ... for each revoked Certificate that has expired" (clause 4.6.3: before the time reference). */
    for (i = 0u; i < URDOS_CRL_KEPT_ENTRIES; i++) {
        uint8_t *k = entry_at(kept, i);

        if (entry_used(kept, k) && entry_expiration(k) != 0u && entry_expiration(k) < ltr) {
            memset(k, 0, URDOS_CRL_ENTRY_LEN);
        }
    }
    if (fresh) {
        memset(s, 0, URDOS_CRL_STATE_LEN);
        s[S_USED] = 1u;
        s[S_ID_LEN] = (uint8_t)c.authority_key_id.len;
        memcpy(&s[S_ID], c.authority_key_id.data, c.authority_key_id.len);
    }
    /* Step 3: "add a new Certificate entry ... for each newly revoked Certificate"; removeFromCRL takes one out (RFC 5280 clause 5.3.1). */
    at = 0u;
    while (c.revoked.tag != 0u && at < c.revoked.length) {
        uint8_t *found = NULL;
        uint8_t *free_entry = NULL;

        (void)next(&c.revoked, &at, &item);
        (void)entry27_read(&item, &c, &e);
        for (i = 0u; i < URDOS_CRL_KEPT_ENTRIES; i++) {
            uint8_t *k = entry_at(kept, i);

            if (entry_used(kept, k) && k[E_STATE] == slot && k[E_SERIAL_LEN] == e.serial.len && memcmp(&k[E_SERIAL], e.serial.data, e.serial.len) == 0) {
                found = k;
            } else if (!entry_used(kept, k) && free_entry == NULL) {
                free_entry = k;
            }
        }
        if (e.remove) {
            if (found != NULL) {
                memset(found, 0, URDOS_CRL_ENTRY_LEN);
            }
            continue;
        }
        /* An entry that has expired already is not kept (step 2 would take it out). */
        if (e.expiration != 0u && e.expiration < ltr) {
            continue;
        }
        if (found == NULL) {
            if (free_entry == NULL) {
                return URDOS_CRL_LOAD_NOT_ENOUGH_MEMORY_SPACE;
            }
            found = free_entry;
            found[E_STATE] = (uint8_t)slot;
            found[E_SERIAL_LEN] = (uint8_t)e.serial.len;
            memcpy(&found[E_SERIAL], e.serial.data, e.serial.len);
        }
        for (i = 0u; i < 8u; i++) {
            found[E_EXPIRATION + i] = (uint8_t)(e.expiration >> (56u - 8u * i));
        }
    }
    /* Step 4: "Store the new CRL number ... Optionally, update the list of processed part numbers of this CRL." */
    if (order != 0 || s[S_TOTAL] != c.total) {
        memset(&s[S_PARTS], 0, 4u);
    }
    s[S_HAS_NUMBER] = 1u;
    s[S_NUMBER_LEN] = (uint8_t)c.number.len;
    memset(&s[S_NUMBER], 0, URDOS_CRL_NUMBER_MAX);
    memcpy(&s[S_NUMBER], c.number.data, c.number.len);
    s[S_TOTAL] = (uint8_t)c.total;
    if (c.total != 0u) {
        s[S_PARTS + (c.part - 1u) / 8u] |= (uint8_t)(1u << ((c.part - 1u) % 8u));
    }
    missing_parts(s, loaded);
    /* A complete CRL processed whole: the base a delta CRL may name. */
    if (!c.delta && loaded->missing_count == 0u) {
        s[S_HAS_COMPLETE] = 1u;
        s[S_COMPLETE_LEN] = (uint8_t)c.number.len;
        memset(&s[S_COMPLETE], 0, URDOS_CRL_NUMBER_MAX);
        memcpy(&s[S_COMPLETE], c.number.data, c.number.len);
    }
    loaded->kept_changed = true;
    return URDOS_CRL_LOAD_OK;
}

bool urdos_crl_kept_revoked(const uint8_t kept[URDOS_CRL_KEPT_LEN], urdos_rsp_span issuer_key_id, urdos_rsp_span serial)
{
    urdos_der_item item;
    urdos_rsp_span m;
    size_t i;

    if (kept == NULL || issuer_key_id.data == NULL || serial.data == NULL || serial.len == 0u) {
        return false;
    }
    item.tag = TAG_INTEGER;
    item.value = serial.data;
    item.length = (uint32_t)serial.len;
    if (serial.len > URDOS_CRL_NUMBER_MAX + 1u || !magnitude(&item, URDOS_CRL_NUMBER_MAX, &m)) {
        return false;
    }
    for (i = 0u; i < URDOS_CRL_KEPT_ENTRIES; i++) {
        const uint8_t *k = &kept[ENTRIES + i * URDOS_CRL_ENTRY_LEN];
        const uint8_t *s;

        if (!entry_used(kept, k)) {
            continue;
        }
        s = &kept[STATES + k[E_STATE] * URDOS_CRL_STATE_LEN];
        if (s[S_ID_LEN] == issuer_key_id.len && memcmp(&s[S_ID], issuer_key_id.data, issuer_key_id.len) == 0 && k[E_SERIAL_LEN] == m.len &&
            memcmp(&k[E_SERIAL], m.data, m.len) == 0) {
            return true;
        }
    }
    return false;
}
