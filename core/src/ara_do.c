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
 * UrdOS: the data objects of Secure Element Access Control (GPD_SPE_013 v1.1.0.10, "SEAC", chapter 6, pages 65 to 74;
 * Annex B, page 89), parsed and built without a file system (urdos/ara.h). A rule is a REF-AR-DO of Table 6-6; it is
 * normalised when it comes in: "when a data object (DO) is constructed from other DOs, the order as defined in the DO
 * description shall be enforced" (page 65), "When receiving a BER-TLV with an unknown tag, the ... ARA-M/ARA-C shall
 * discard the BER-TLV object and all data within it" (same page), every length re-encoded in its shortest form, so
 * that two rules for the same target have the same octets of REF-DO.
 */
#include <string.h>

#include "ara_internal.h"

/* Annex B, Table B-1 (page 89): the tags this file reads or writes. */
#define TAG_AID_REF 0x4Fu
#define TAG_AID_IMPLICIT 0xC0u
#define TAG_DEVICE_APP_ID 0xC1u
#define TAG_APDU_AR 0xD0u
#define TAG_NFC_AR 0xD1u
#define TAG_REF_DO 0xE1u
#define TAG_REF_AR_DO 0xE2u
#define TAG_AR_DO 0xE3u

/* Table 6-3: an AID of 5 to 16 octets, or none; Table 6-4: a DeviceAppID of 32 (SHA-256) or 20 octets, or none. */
#define AID_REF_MIN 5u
#define AID_REF_MAX 16u
#define DEVICE_APP_ID_SHA256 32u
#define DEVICE_APP_ID_SHORT 20u
/* Table 6-8: one octet, NEVER '00' or ALWAYS '01', or APDU filters of eight octets each. */
#define APDU_FILTER 8u

/* One BER-TLV of `in` from `*at`: its tag (one or more octets), its length (X.690 clause 8.1.3, at most '82'), its value. */
typedef struct {
    uint32_t tag;
    const uint8_t *value;
    size_t len;
} tlv;

static bool next_tlv(const uint8_t *in, size_t len, size_t *at, tlv *t)
{
    size_t i = *at;
    size_t n;

    if (i >= len) {
        return false;
    }
    t->tag = in[i++];
    /* X.690 clause 8.1.2.4: tag number 31 in the first octet, then octets with b8 set but the last. */
    if ((t->tag & 0x1Fu) == 0x1Fu) {
        unsigned more = 0u;

        do {
            if (i >= len || more == 3u) {
                return false;
            }
            t->tag = (t->tag << 8) | in[i];
            more++;
        } while ((in[i++] & 0x80u) != 0u);
    }
    if (i >= len) {
        return false;
    }
    n = in[i++];
    if (n == 0x81u) {
        if (i >= len) {
            return false;
        }
        n = in[i++];
    } else if (n == 0x82u) {
        if (i + 1u >= len) {
            return false;
        }
        n = ((size_t)in[i] << 8) | in[i + 1u];
        i += 2u;
    } else if (n >= 0x80u) {
        return false;
    }
    if (n > len - i) {
        return false;
    }
    t->value = &in[i];
    t->len = n;
    *at = i + n;
    return true;
}

/* Annex B: every tag the document defines. A defined tag where the document puts another is malformed, not unknown. */
static bool defined_tag(uint32_t tag)
{
    switch (tag) {
    case 0x4Fu:
    case 0xC0u:
    case 0xC1u:
    case 0xD0u:
    case 0xD1u:
    case 0xDF20u:
    case 0xDF21u:
    case 0xE1u:
    case 0xE2u:
    case 0xE3u:
    case 0xE4u:
    case 0xE5u:
    case 0xE6u:
    case 0xE7u:
    case 0xF0u:
    case 0xF1u:
    case 0xF2u:
    case 0xF3u:
    case 0xF4u:
    case 0xF5u:
    case 0xF6u:
    case 0xF7u:
    case 0xF8u:
    case 0xFF40u:
    case 0xFF50u:
    case 0xFF70u:
    case 0xFF7Fu:
        return true;
    default:
        return false;
    }
}

size_t urdos_ara_length(size_t len, uint8_t *out)
{
    if (len < 0x80u) {
        out[0] = (uint8_t)len;
        return 1u;
    }
    if (len <= 0xFFu) {
        out[0] = 0x81u;
        out[1] = (uint8_t)len;
        return 2u;
    }
    out[0] = 0x82u;
    out[1] = (uint8_t)(len >> 8);
    out[2] = (uint8_t)len;
    return 3u;
}

/* A tag of one octet, its length and its value into `out` at `*at`; false when it does not fit `cap`. */
static bool put(uint8_t *out, size_t cap, size_t *at, uint8_t tag, const uint8_t *value, size_t len)
{
    uint8_t l[3];
    size_t ln = urdos_ara_length(len, l);

    if (*at + 1u + ln + len > cap) {
        return false;
    }
    out[*at] = tag;
    memcpy(&out[*at + 1u], l, ln);
    if (len != 0u) {
        memmove(&out[*at + 1u + ln], value, len);
    }
    *at += 1u + ln + len;
    return true;
}

/*
 * The REF-DO's value (Table 6-5): an AID-REF-DO of Table 6-3 ('4F' with 0 or 5 to 16 octets, or 'C0' empty), then a
 * DeviceAppID-REF-DO of Table 6-4 ('C1' with 0, 20 or 32 octets), unknown tags discarded (*unknown set). The two found
 * point into `in`. False for a missing one, a second one, the wrong order or a length the tables do not have.
 */
static bool ref_do(const uint8_t *in, size_t len, tlv *aid, tlv *dev, bool *unknown)
{
    size_t at = 0u;
    bool have_aid = false;
    bool have_dev = false;
    tlv t;

    while (at < len) {
        if (!next_tlv(in, len, &at, &t)) {
            return false;
        }
        if (t.tag == TAG_AID_REF || t.tag == TAG_AID_IMPLICIT) {
            if (have_aid || have_dev) {
                return false;
            }
            if (t.tag == TAG_AID_REF ? (t.len != 0u && (t.len < AID_REF_MIN || t.len > AID_REF_MAX)) : t.len != 0u) {
                return false;
            }
            *aid = t;
            have_aid = true;
        } else if (t.tag == TAG_DEVICE_APP_ID) {
            if (have_dev || !have_aid || (t.len != 0u && t.len != DEVICE_APP_ID_SHORT && t.len != DEVICE_APP_ID_SHA256)) {
                return false;
            }
            *dev = t;
            have_dev = true;
        } else if (defined_tag(t.tag)) {
            return false;
        } else {
            *unknown = true;
        }
    }
    return have_aid && have_dev;
}

/*
 * The AR-DO's value (Table 6-7): an APDU-AR-DO (Table 6-8), an NFC-AR-DO (Table 6-9), or both in that order. `empty`:
 * the members of a Command-Delete's REF-AR-DO, "tag present, length field set to 0" (Table 5-4).
 */
static bool ar_do(const uint8_t *in, size_t len, tlv *apdu, bool *has_apdu, tlv *nfc, bool *has_nfc, bool *unknown, bool empty)
{
    size_t at = 0u;
    tlv t;

    *has_apdu = false;
    *has_nfc = false;
    while (at < len) {
        if (!next_tlv(in, len, &at, &t)) {
            return false;
        }
        if (t.tag == TAG_APDU_AR) {
            if (*has_apdu || *has_nfc) {
                return false;
            }
            if (empty ? t.len != 0u
                      : !((t.len == 1u && t.value[0] <= 0x01u) || (t.len != 0u && t.len % APDU_FILTER == 0u))) {
                return false;
            }
            *apdu = t;
            *has_apdu = true;
        } else if (t.tag == TAG_NFC_AR) {
            if (*has_nfc || (empty ? t.len != 0u : (t.len != 1u || t.value[0] > 0x01u))) {
                return false;
            }
            *nfc = t;
            *has_nfc = true;
        } else if (defined_tag(t.tag)) {
            return false;
        } else {
            *unknown = true;
        }
    }
    return *has_apdu || *has_nfc;
}

/* The REF-AR-DO's value: a REF-DO then an AR-DO ("The REF-DO must correspond to the succeeding AR-DO", Table 6-6). */
static bool ref_ar_do(const uint8_t *in, size_t len, tlv *ref, tlv *ar, bool *unknown)
{
    size_t at = 0u;
    bool have_ref = false;
    bool have_ar = false;
    tlv t;

    while (at < len) {
        if (!next_tlv(in, len, &at, &t)) {
            return false;
        }
        if (t.tag == TAG_REF_DO) {
            if (have_ref || have_ar) {
                return false;
            }
            *ref = t;
            have_ref = true;
        } else if (t.tag == TAG_AR_DO) {
            if (have_ar || !have_ref) {
                return false;
            }
            *ar = t;
            have_ar = true;
        } else if (defined_tag(t.tag)) {
            return false;
        } else {
            *unknown = true;
        }
    }
    return have_ref && have_ar;
}

size_t urdos_ara_rule_build(const uint8_t *aid_ref, size_t aid_ref_len, const uint8_t *dev_ref, size_t dev_ref_len, const uint8_t *apdu,
                            size_t apdu_len, const uint8_t *nfc, size_t nfc_len, uint8_t *out, size_t cap)
{
    uint8_t l[3];
    size_t ref_len = aid_ref_len + dev_ref_len;
    size_t ar_len = apdu_len + nfc_len;
    size_t body = 1u + urdos_ara_length(ref_len, l) + ref_len + 1u + urdos_ara_length(ar_len, l) + ar_len;
    size_t at = 0u;

    /* Table 6-7: an AR-DO holds one access rule or two; `out` shares no octet with the parts. */
    if (ar_len == 0u || 1u + urdos_ara_length(body, l) + body > cap) {
        return 0u;
    }
    out[at++] = TAG_REF_AR_DO;
    at += urdos_ara_length(body, &out[at]);
    out[at++] = TAG_REF_DO;
    at += urdos_ara_length(ref_len, &out[at]);
    memcpy(&out[at], aid_ref, aid_ref_len);
    at += aid_ref_len;
    memcpy(&out[at], dev_ref, dev_ref_len);
    at += dev_ref_len;
    out[at++] = TAG_AR_DO;
    at += urdos_ara_length(ar_len, &out[at]);
    if (apdu_len != 0u) {
        memcpy(&out[at], apdu, apdu_len);
        at += apdu_len;
    }
    if (nfc_len != 0u) {
        memcpy(&out[at], nfc, nfc_len);
        at += nfc_len;
    }
    return at;
}

urdos_sw urdos_ara_rule_normalise(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t aid_ref[2u + AID_REF_MAX];
    uint8_t dev_ref[2u + DEVICE_APP_ID_SHA256];
    uint8_t nfc_ref[3];
    uint8_t l[3];
    size_t aid_len = 0u;
    size_t dev_len = 0u;
    size_t nfc_len = 0u;
    size_t ref_len;
    size_t ar_len;
    size_t body;
    size_t at = 0u;
    bool unknown = false;
    bool has_apdu = false;
    bool has_nfc = false;
    tlv top;
    tlv ref;
    tlv ar;
    tlv aid;
    tlv dev;
    tlv apdu;
    tlv nfc;

    *out_len = 0u;
    /* The value of Command-Store-REF-AR-DO is "The REF-AR-DO" (Table 5-2): one, whole, nothing after it. */
    if (!next_tlv(in, len, &at, &top) || top.tag != TAG_REF_AR_DO || at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 5.1.1.1 (page 55): "If required data objects are missing ... discard the whole rule ... '6A 80'". */
    if (!ref_ar_do(top.value, top.len, &ref, &ar, &unknown) || !ref_do(ref.value, ref.len, &aid, &dev, &unknown) ||
        !ar_do(ar.value, ar.len, &apdu, &has_apdu, &nfc, &has_nfc, &unknown, false)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!put(aid_ref, sizeof(aid_ref), &aid_len, (uint8_t)aid.tag, aid.value, aid.len) ||
        !put(dev_ref, sizeof(dev_ref), &dev_len, TAG_DEVICE_APP_ID, dev.value, dev.len) ||
        (has_nfc && !put(nfc_ref, sizeof(nfc_ref), &nfc_len, TAG_NFC_AR, nfc.value, nfc.len))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Every length in its shortest form, forward into `out` (which shares no octet with `in`). */
    ref_len = aid_len + dev_len;
    ar_len = (has_apdu ? 1u + urdos_ara_length(apdu.len, l) + apdu.len : 0u) + nfc_len;
    body = 1u + urdos_ara_length(ref_len, l) + ref_len + 1u + urdos_ara_length(ar_len, l) + ar_len;
    if (1u + urdos_ara_length(body, l) + body > cap) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    at = 0u;
    out[at++] = TAG_REF_AR_DO;
    at += urdos_ara_length(body, &out[at]);
    out[at++] = TAG_REF_DO;
    at += urdos_ara_length(ref_len, &out[at]);
    memcpy(&out[at], aid_ref, aid_len);
    at += aid_len;
    memcpy(&out[at], dev_ref, dev_len);
    at += dev_len;
    out[at++] = TAG_AR_DO;
    at += urdos_ara_length(ar_len, &out[at]);
    if (has_apdu) {
        (void)put(out, cap, &at, TAG_APDU_AR, apdu.value, apdu.len);
    }
    memcpy(&out[at], nfc_ref, nfc_len);
    at += nfc_len;
    *out_len = at;
    /* Page 63: "discard the unknown BER-TLVs in the REF-AR-DO and all associated data, store the rest ... '63 82'". */
    return unknown ? (urdos_sw)0x6382u : URDOS_SW_OK;
}

bool urdos_ara_ref_do_valid(const uint8_t *value, size_t len)
{
    bool unknown = false;
    tlv aid;
    tlv dev;

    return ref_do(value, len, &aid, &dev, &unknown) && !unknown;
}

bool urdos_ara_rule_parts(const uint8_t *rule, size_t len, urdos_ara_parts *parts)
{
    size_t at = 0u;
    size_t ref_at = 0u;
    bool unknown = false;
    bool has_apdu = false;
    bool has_nfc = false;
    tlv top;
    tlv ref;
    tlv ar;
    tlv aid;
    tlv dev;
    tlv apdu;
    tlv nfc;

    memset(parts, 0, sizeof(*parts));
    if (!next_tlv(rule, len, &at, &top) || top.tag != TAG_REF_AR_DO || at != len || !ref_ar_do(top.value, top.len, &ref, &ar, &unknown) ||
        !ref_do(ref.value, ref.len, &aid, &dev, &unknown) || !ar_do(ar.value, ar.len, &apdu, &has_apdu, &nfc, &has_nfc, &unknown, false) ||
        unknown) {
        return false;
    }
    parts->ref = ref.value;
    parts->ref_len = ref.len;
    /* The AID-REF-DO whole: it begins where the REF-DO's value does. */
    (void)next_tlv(ref.value, ref.len, &ref_at, &aid);
    parts->aid_ref = ref.value;
    parts->aid_ref_len = ref_at;
    parts->dev_ref = &ref.value[ref_at];
    parts->dev_ref_len = ref.len - ref_at;
    if (has_apdu) {
        parts->apdu = apdu.value - (apdu.len < 0x80u ? 2u : (apdu.len <= 0xFFu ? 3u : 4u));
        parts->apdu_len = (size_t)(apdu.value + apdu.len - parts->apdu);
    }
    if (has_nfc) {
        parts->nfc = nfc.value - 2u;
        parts->nfc_len = 3u;
    }
    return true;
}

int urdos_ara_delete_parse(const uint8_t *value, size_t len, uint8_t *ref, size_t *ref_len, bool *apdu, bool *nfc)
{
    size_t at = 0u;
    bool unknown = false;
    tlv top;
    tlv r;
    tlv a;
    tlv aid;
    tlv dev;
    tlv x;
    tlv y;

    *ref_len = 0u;
    *apdu = false;
    *nfc = false;
    if (len == 0u) {
        return URDOS_ARA_DELETE_ALL;
    }
    if (!next_tlv(value, len, &at, &top) || at != len) {
        return -1;
    }
    if (top.tag == TAG_AID_REF || top.tag == TAG_AID_IMPLICIT) {
        if (top.tag == TAG_AID_REF ? (top.len != 0u && (top.len < AID_REF_MIN || top.len > AID_REF_MAX)) : top.len != 0u) {
            return -1;
        }
        if (!put(ref, 2u + AID_REF_MAX, ref_len, (uint8_t)top.tag, top.value, top.len)) {
            return -1;
        }
        return URDOS_ARA_DELETE_AID;
    }
    if (top.tag == TAG_REF_DO) {
        if (!ref_do(top.value, top.len, &aid, &dev, &unknown) || unknown || !put(ref, URDOS_ARA_REF_MAX, ref_len, (uint8_t)aid.tag, aid.value, aid.len) ||
            !put(ref, URDOS_ARA_REF_MAX, ref_len, TAG_DEVICE_APP_ID, dev.value, dev.len)) {
            return -1;
        }
        return URDOS_ARA_DELETE_REF;
    }
    if (top.tag == TAG_REF_AR_DO) {
        if (!ref_ar_do(top.value, top.len, &r, &a, &unknown) || !ref_do(r.value, r.len, &aid, &dev, &unknown) ||
            !ar_do(a.value, a.len, &x, apdu, &y, nfc, &unknown, true) || unknown ||
            !put(ref, URDOS_ARA_REF_MAX, ref_len, (uint8_t)aid.tag, aid.value, aid.len) || !put(ref, URDOS_ARA_REF_MAX, ref_len, TAG_DEVICE_APP_ID, dev.value, dev.len)) {
            return -1;
        }
        return URDOS_ARA_DELETE_PARTS;
    }
    return -1;
}

bool urdos_ara_register_aid(const uint8_t *value, size_t len, unsigned i, const uint8_t **aid, size_t *aid_len, bool *valid)
{
    size_t at = 0u;
    unsigned n = 0u;
    tlv t;

    *valid = true;
    while (at < len) {
        if (!next_tlv(value, len, &at, &t) || t.tag != TAG_AID_REF || t.len < AID_REF_MIN || t.len > AID_REF_MAX) {
            *valid = false;
            return false;
        }
        if (n == i) {
            *aid = t.value;
            *aid_len = t.len;
            return true;
        }
        n++;
    }
    *valid = len != 0u;
    return false;
}

bool urdos_ara_tlv(const uint8_t *in, size_t len, size_t *at, uint32_t *tag, const uint8_t **value, size_t *value_len)
{
    tlv t;

    if (!next_tlv(in, len, at, &t)) {
        return false;
    }
    *tag = t.tag;
    *value = t.value;
    *value_len = t.len;
    return true;
}

bool urdos_ara_ref_canonical(const uint8_t *value, size_t len, uint8_t *out, size_t *out_len)
{
    bool unknown = false;
    tlv aid;
    tlv dev;

    *out_len = 0u;
    return ref_do(value, len, &aid, &dev, &unknown) && !unknown && put(out, URDOS_ARA_REF_MAX, out_len, (uint8_t)aid.tag, aid.value, aid.len) &&
           put(out, URDOS_ARA_REF_MAX, out_len, TAG_DEVICE_APP_ID, dev.value, dev.len);
}
