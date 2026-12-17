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
 * UrdOS: the pieces of C23's direct download that read no state (urdos/esipa.h): the Activation Code's fields
 * the IPA needs on its own (SGP.22 v2.7 clause 4.1, Table 8, page 124), the SM-DP+ OID of the Activation Code as
 * the content octets of an OBJECT IDENTIFIER, and the SM-DP+ OID of CERT.DPauth.ECDSA (Table 13: subjectAltName
 * registeredID), for the check of SGP.32 v1.3 clause 3.2.3.1 step 5 (page 55): "the IPA SHALL verify that the
 * SM-DP+ OID contained in the CERT.DPauth.ECDSA returned by the SM-DP+ is identical to the SM-DP+ OID if the IPA
 * has acquired it from the Activation Code at step (4). If the comparison fails, the procedure SHALL stop."
 */
#include <string.h>

#include "urdos/der_out.h"
#include "urdos/esipa.h"

#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)
#define TAG_OCTETS URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OCTET_STRING)
/* X.680 (02/2021) Table 1: OBJECT IDENTIFIER is universal 6. */
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 6u)
/* RFC 5280 clause 4.1: extensions [3] EXPLICIT; clause 4.2.1.6: GeneralName registeredID [8] (implicit, primitive). */
#define TAG_EXTENSIONS URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 3u)
#define TAG_REGISTERED_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 8u)
/* RFC 5280 clause 4.2.1.6: id-ce-subjectAltName { id-ce 17 }, id-ce { 2 5 29 }. */
static const uint8_t OID_SUBJECT_ALT_NAME[] = { 0x55u, 0x1Du, 0x11u };

/*
 * Table 8: AC_Format "1", "$", SM-DP+ Address (M), "$", AC_Token (M, MAY be zero-length: clause 4.1.1), then "$" and the
 * SM-DP+ OID (O), "$" and the Confirmation Code Required Flag (O, "SHALL be present and set to "1" if Confirmation Code is
 * required; otherwise it SHALL be absent"). "The Device SHALL ignore a delimiter and any further parameters following
 * those defined in Table 8", and "SHALL treat an AC_Format other than "1" as invalid". The maximum length is 255
 * characters. A flag that is neither absent nor "1" is no Activation Code of the table.
 */
bool urdos_esipa_ac_read(const uint8_t *text, size_t len, urdos_esipa_ac *ac)
{
    urdos_esipa_octets field[5];
    size_t count = 0u;
    size_t at = 0u;
    size_t start = 0u;

    if (text == NULL || ac == NULL || len > 255u) {
        return false;
    }
    memset(ac, 0, sizeof(*ac));
    memset(field, 0, sizeof(field));
    for (at = 0u; at <= len && count < 5u; at++) {
        if (at == len || text[at] == '$') {
            field[count].data = &text[start];
            field[count].len = at - start;
            count++;
            start = at + 1u;
        }
    }
    if (count < 3u || field[0].len != 1u || field[0].data[0] != '1' || field[1].len == 0u) {
        return false;
    }
    ac->address = field[1];
    ac->token = field[2];
    if (count >= 4u && field[3].len > 0u) {
        ac->oid = field[3];
    }
    if (count >= 5u && field[4].len > 0u) {
        if (field[4].len != 1u || field[4].data[0] != '1') {
            return false;
        }
        ac->cc_required = true;
    }
    return true;
}

/* One arc of the dotted form: digits only, no leading zero but "0" itself, at most 32 bits. */
static bool arc_of(const uint8_t *text, size_t len, uint32_t *arc)
{
    uint64_t value = 0u;
    size_t i;

    if (len == 0u || len > 10u || (len > 1u && text[0] == '0')) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        value = value * 10u + (uint64_t)(text[i] - '0');
    }
    if (value > 0xFFFFFFFFu) {
        return false;
    }
    *arc = (uint32_t)value;
    return true;
}

/* A subidentifier in base 128, the high bit set on every octet but the last (X.690 (02/2021) clause 8.19.2). */
static bool put_subidentifier(uint64_t value, uint8_t *out, size_t cap, size_t *at)
{
    uint8_t digits[10];
    size_t n = 0u;

    do {
        digits[n++] = (uint8_t)(value & 0x7Fu);
        value >>= 7;
    } while (value != 0u);
    if (cap - *at < n) {
        return false;
    }
    while (n > 0u) {
        n--;
        out[(*at)++] = (uint8_t)(digits[n] | (n > 0u ? 0x80u : 0x00u));
    }
    return true;
}

/*
 * The dotted form of an OBJECT IDENTIFIER as its content octets (X.690 (02/2021) clause 8.19): the first two arcs as one
 * subidentifier, 40 * X + Y (clause 8.19.4), X of 0, 1 or 2 and Y below 40 when X is 0 or 1 (its NOTE: "only three values
 * are allocated from the root node, and at most 39 subsequent values from nodes reached by X = 0 and X = 1"); clause 8.19.3
 * makes the subidentifiers one fewer than the components, so two arcs at least.
 */
bool urdos_esipa_oid_encode(const uint8_t *text, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint32_t arcs[2] = { 0u, 0u };
    size_t count = 0u;
    size_t start = 0u;
    size_t at;
    size_t written = 0u;

    if (text == NULL || out == NULL || out_len == NULL || len == 0u) {
        return false;
    }
    for (at = 0u; at <= len; at++) {
        uint32_t arc;

        if (at < len && text[at] != '.') {
            continue;
        }
        if (!arc_of(&text[start], at - start, &arc)) {
            return false;
        }
        start = at + 1u;
        if (count < 2u) {
            arcs[count] = arc;
            if (count == 1u) {
                if (arcs[0] > 2u || (arcs[0] < 2u && arcs[1] >= 40u) ||
                    !put_subidentifier((uint64_t)arcs[0] * 40u + arcs[1], out, cap, &written)) {
                    return false;
                }
            }
        } else if (!put_subidentifier(arc, out, cap, &written)) {
            return false;
        }
        count++;
    }
    if (count < 2u) {
        return false;
    }
    *out_len = written;
    return true;
}

/*
 * The registeredID of a certificate's subjectAltName (RFC 5280 clause 4.2.1.6), as its content octets: where SGP.22 v2.7
 * Table 13 puts the SM-DP+ OID of CERT.DPauth.ECDSA ("extnValue = { registeredID (8) = SM-DP+ OID}"). False: the
 * certificate does not read as one, has no subjectAltName, none or more than one registeredID in it, or one that is no
 * OBJECT IDENTIFIER of DER.
 */
bool urdos_esipa_certificate_oid(const uint8_t *certificate, size_t len, urdos_esipa_octets *oid)
{
    urdos_der_item whole;
    urdos_der_item tbs;
    urdos_der_item item;
    urdos_der_item extensions;
    size_t at = 0u;
    bool found = false;

    oid->data = NULL;
    oid->len = 0u;
    if (certificate == NULL || urdos_der_in_whole(certificate, len, TAG_SEQUENCE, &whole) != URDOS_DER_FITS ||
        urdos_der_in_next(whole.value, whole.length, &at, &tbs) != URDOS_DER_IN_ITEM || tbs.tag != TAG_SEQUENCE) {
        return false;
    }
    /* TBSCertificate: the extensions [3] are its last member when present (RFC 5280 clause 4.1). */
    at = 0u;
    memset(&extensions, 0, sizeof(extensions));
    while (urdos_der_in_next(tbs.value, tbs.length, &at, &item) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_EXTENSIONS) {
            extensions = item;
        }
    }
    if (extensions.value == NULL || urdos_der_in_whole(extensions.value, extensions.length, TAG_SEQUENCE, &whole) != URDOS_DER_FITS) {
        return false;
    }
    at = 0u;
    while (urdos_der_in_next(whole.value, whole.length, &at, &item) == URDOS_DER_IN_ITEM) {
        /* Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
        urdos_der_item id;
        urdos_der_item member;
        urdos_der_item names;
        urdos_der_item name;
        size_t in = 0u;
        size_t inner = 0u;

        if (item.tag != TAG_SEQUENCE || urdos_der_in_next(item.value, item.length, &in, &id) != URDOS_DER_IN_ITEM || id.tag != TAG_OID ||
            id.length != sizeof(OID_SUBJECT_ALT_NAME) || memcmp(id.value, OID_SUBJECT_ALT_NAME, sizeof(OID_SUBJECT_ALT_NAME)) != 0) {
            continue;
        }
        if (found) {
            return false;   /* the extension twice (RFC 5280 clause 4.2: "MUST NOT include more than one instance") */
        }
        do {
            if (urdos_der_in_next(item.value, item.length, &in, &member) != URDOS_DER_IN_ITEM) {
                return false;
            }
        } while (member.tag != TAG_OCTETS);
        if (urdos_der_in_whole(member.value, member.length, TAG_SEQUENCE, &names) != URDOS_DER_FITS) {
            return false;
        }
        while (urdos_der_in_next(names.value, names.length, &inner, &name) == URDOS_DER_IN_ITEM) {
            if (name.tag != TAG_REGISTERED_ID) {
                continue;
            }
            /* Table 14 of the TLS certificate: "only one registeredID entry"; Table 13 has one. Two name no one OID. */
            if (oid->data != NULL || !urdos_der_in_oid(name.value, name.length)) {
                oid->data = NULL;
                oid->len = 0u;
                return false;
            }
            oid->data = name.value;
            oid->len = name.length;
        }
        found = true;
    }
    return oid->data != NULL;
}
