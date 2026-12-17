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
 * UrdOS: the failure report of an abandoned administration session (OMA SCWS V1.2.1 clause 14.3.2.8: "If the
 * administration session is abandoned (fatal error or maximum number of retry attempts is reached) and if the triggering
 * event has required a failure report (see 14.3.2.9.7) than an SMS-MO SHALL be emitted. The failure SMS-MO report SHALL
 * be formatted according to [3GPP TS 31.115]"; urdos/scp81.h). The session that sends it is core/src/scp81.c.
 */
#include "urdos/scp81.h"

#include <string.h>

#include "urdos/scws.h"

/* COMPREHENSION-TLV tags of TS 102 223 v18.3 clause 9.3 for the SEND SHORT MESSAGE's objects (CR set as the card writes them). */
#define TAG_ALPHA 0x85u
#define TAG_ADDRESS 0x86u
#define TAG_SMS_TPDU 0x8Bu

/* TS 23.040 v19 clause 9.2.3: TP-MTI '01' (SMS-SUBMIT), TP-VPF '00' (no TP-VP), TP-UDHI set (clause 9.2.3.23; TS 31.115 v19 clause 4.1). */
#define SUBMIT_FIRST_OCTET 0x41u
/* When the triggering message is not known: no interworking (TS 23.040 v19 clause 9.2.3.9), 8-bit data (TS 31.115 v19 clause 4.1: "binary (8 bit data)"). */
#define DEFAULT_PID 0x00u
#define DEFAULT_DCS 0x04u
/* TS 31.115 v19 clause 4.2: the UDH of a Command Packet (UDHL, CPI '70', IEIDLa '00'). */
#define UDH_LEN 3u
/* TS 102 225 v19 Table 1 from the SPI to the PCNTR, without RC/CC/DS: SPI 2, KIc 1, KID 1, TAR 3, CNTR 5, PCNTR 1. */
#define CHL 13u
/* TS 23.040 v19 clause 9.2.3.24: 140 octets of TP-UD in one SM. */
#define UD_MAX 140u

size_t urdos_scws_failure_report(uint8_t code, const uint8_t *context, uint8_t context_len, const char *uri, size_t uri_len, size_t room,
                                 uint8_t *out, size_t cap)
{
    /* Clause 14.3.2.9.8: "Length (1+A+B)" of one octet, so the TLV's value is 127 octets at most. */
    size_t limit = (room < cap) ? room : cap;
    size_t at = 0u;
    size_t ctx = (context_len != 0u) ? 2u + (size_t)context_len : 0u;

    if (limit > 2u + 0x7Fu) {
        limit = 2u + 0x7Fu;
    }
    if (out == NULL || 3u + ctx > limit || context_len > 0x7Fu) {
        return 0u;
    }
    out[at++] = URDOS_SCWS_TAG_FAILURE_REPORT;
    out[at++] = 0u;
    out[at++] = code;
    if (context_len != 0u) {
        out[at++] = URDOS_SCWS_TAG_CONTEXTUAL_MESSAGE;
        out[at++] = context_len;
        memcpy(&out[at], context, context_len);
        at += context_len;
    }
    /* "In order to avoid concatenation of SMS-MO the card administration agent may truncate the value of the URI." */
    if (uri != NULL && uri_len != 0u && at + 3u <= limit) {
        size_t n = limit - at - 2u;

        if (n > uri_len) {
            n = uri_len;
        }
        out[at++] = URDOS_SCWS_TAG_ADMINISTRATION_URI;
        out[at++] = (uint8_t)n;
        memcpy(&out[at], uri, n);
        at += n;
    }
    out[1] = (uint8_t)(at - 2u);
    return at;
}

/* One object of `v`, the tag read with b8 masked (clause 14.3.2.10) and a length of one octet under '80'. */
typedef struct {
    uint8_t tag; /* with CR set */
    const uint8_t *value;
    uint8_t len;
} object;

static bool object_at(const uint8_t *v, size_t len, size_t *at, object *o)
{
    if (*at + 2u > len || v[*at + 1u] > 0x7Fu || *at + 2u + v[*at + 1u] > len) {
        return false;
    }
    o->tag = (uint8_t)(v[*at] | 0x80u);
    o->len = v[*at + 1u];
    o->value = &v[*at + 2u];
    *at += 2u + o->len;
    return true;
}

/* A TS 23.040 v19 clause 9.1.2.5 address: its semi-octets' count, the type of address, the digits; 2 to 12 octets. */
static bool address_sound(const uint8_t *a, size_t len)
{
    return len >= 2u && len <= 12u && a[0] <= 20u && len == 2u + ((size_t)a[0] + 1u) / 2u;
}

static bool put(uint8_t *out, size_t cap, size_t *at, uint8_t tag, const uint8_t *value, size_t len)
{
    size_t head = (len < 0x80u) ? 2u : 3u;

    if (len > 0xFFu || *at + head + len > cap) {
        return false;
    }
    out[(*at)++] = tag;
    if (head == 3u) {
        out[(*at)++] = 0x81u;
    }
    out[(*at)++] = (uint8_t)len;
    if (len != 0u) {
        memcpy(&out[*at], value, len);
    }
    *at += len;
    return true;
}

urdos_scws_sms_result urdos_scws_failure_sms(const uint8_t *tlv87, size_t len87, const urdos_scp81_origin *origin, const uint8_t *report,
                                             size_t report_len, uint8_t *objects, size_t cap, size_t *out_len)
{
    object outer;
    object o;
    object da = { 0u, NULL, 0u };
    object sc = { 0u, NULL, 0u };
    object alpha = { 0u, NULL, 0u };
    size_t at = 0u;
    uint8_t tpdu[2u + 12u + 3u + UD_MAX];
    size_t t = 0u;
    size_t ud;
    size_t n = 0u;
    bool known = origin != NULL && origin->known;

    *out_len = 0u;
    /* Clause 14.3.2.9.7: the TLV whole, its three parameters optional, each once, in the table's order. */
    if (tlv87 == NULL || !object_at(tlv87, len87, &at, &outer) || at != len87 || outer.tag != URDOS_SCWS_TAG_RETRY_FAILURE_REPORT) {
        return URDOS_SCWS_SMS_MALFORMED;
    }
    at = 0u;
    while (at < outer.len) {
        if (!object_at(outer.value, outer.len, &at, &o)) {
            return URDOS_SCWS_SMS_MALFORMED;
        }
        if (o.tag == URDOS_SCWS_TAG_TP_DESTINATION_ADDRESS && da.tag == 0u && sc.tag == 0u && alpha.tag == 0u && address_sound(o.value, o.len)) {
            da = o;
        } else if (o.tag == TAG_ADDRESS && sc.tag == 0u && alpha.tag == 0u && o.len >= 1u && o.len <= 12u) {
            sc = o;
        } else if (o.tag == TAG_ALPHA && alpha.tag == 0u) {
            alpha = o;
        } else {
            return URDOS_SCWS_SMS_MALFORMED;
        }
    }
    /* "If no TP-Destination Address is present in this TLV, it SHALL be extracted from the TP-Originating Address of the triggering message when available." */
    if (da.tag == 0u) {
        if (!known || !address_sound(origin->oa, origin->oa_len)) {
            return URDOS_SCWS_SMS_NO_DESTINATION;
        }
        da.value = origin->oa;
        da.len = origin->oa_len;
    }
    if (report == NULL || report_len > URDOS_SCWS_REPORT_ROOM) {
        return URDOS_SCWS_SMS_TOO_LONG;
    }
    /* The SMS-SUBMIT: first octet, TP-MR '00' (the card keeps no reference of its own), TP-DA, TP-PID, TP-DCS, TP-UDL, TP-UD. */
    tpdu[t++] = SUBMIT_FIRST_OCTET;
    tpdu[t++] = 0x00u;
    memcpy(&tpdu[t], da.value, da.len);
    t += da.len;
    tpdu[t++] = known ? origin->pid : DEFAULT_PID;
    tpdu[t++] = known ? origin->dcs : DEFAULT_DCS;
    ud = UDH_LEN + 2u + 1u + CHL + report_len;
    tpdu[t++] = (uint8_t)ud;
    /* TS 31.115 v19 clause 4.2 and Table 1: UDHL '02', CPI '70', IEIDLa '00', CPL, CHL, then TS 102 225 v19's header. */
    tpdu[t++] = 0x02u;
    tpdu[t++] = 0x70u;
    tpdu[t++] = 0x00u;
    tpdu[t++] = (uint8_t)((1u + CHL + report_len) >> 8);
    tpdu[t++] = (uint8_t)(1u + CHL + report_len);
    tpdu[t++] = (uint8_t)CHL;
    /* SPI '00 00' (no RC/CC/DS, no ciphering, no counter, no PoR), KIc and KID '00', the triggering packet's TAR. */
    tpdu[t++] = 0x00u;
    tpdu[t++] = 0x00u;
    tpdu[t++] = 0x00u;
    tpdu[t++] = 0x00u;
    tpdu[t++] = known ? origin->tar[0] : 0x00u;
    tpdu[t++] = known ? origin->tar[1] : 0x00u;
    tpdu[t++] = known ? origin->tar[2] : 0x00u;
    memset(&tpdu[t], 0, 5u + 1u);
    t += 5u + 1u;
    if (report_len != 0u) {
        memcpy(&tpdu[t], report, report_len);
    }
    t += report_len;
    /* TS 102 223 v18.3 clause 6.6.9: Alpha identifier (a null one: "the terminal should not give any information to the user", clause 6.4.10), Address, SMS TPDU. */
    if (!put(objects, cap, &n, TAG_ALPHA, alpha.value, alpha.len)) {
        return URDOS_SCWS_SMS_TOO_LONG;
    }
    if (sc.tag != 0u) {
        if (!put(objects, cap, &n, TAG_ADDRESS, sc.value, sc.len)) {
            return URDOS_SCWS_SMS_TOO_LONG;
        }
    } else if (known && origin->sc_len != 0u && origin->sc_len <= sizeof(origin->sc)) {
        if (!put(objects, cap, &n, TAG_ADDRESS, origin->sc, origin->sc_len)) {
            return URDOS_SCWS_SMS_TOO_LONG;
        }
    }
    if (!put(objects, cap, &n, TAG_SMS_TPDU, tpdu, t)) {
        return URDOS_SCWS_SMS_TOO_LONG;
    }
    *out_len = n;
    return URDOS_SCWS_SMS_OK;
}
