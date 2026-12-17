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
 * UrdOS: Secure Channel Protocol '11', the key establishment's request, KeyData, receipt and
 * session (A102); see urdos/scp11.h. GlobalPlatform Card Specification v2.3 Amendment F v1.2,
 * clauses 3.1.2, 4.7, 5.3.2, 6.1.1, 6.5.2.3, 6.6.2.3, Tables 6-2, 6-17, 6-18, 6-19 and 6-23.
 */
#include "urdos/scp11.h"

#include <string.h>

#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/package.h"
#include "urdos/wipe.h"

#define TAG_CRT URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 6u)      /* 'A6' */
#define TAG_SCP URDOS_DER_TAG(URDOS_DER_CONTEXT, 16u)                 /* '90' */
#define TAG_QUALIFIER URDOS_DER_TAG(URDOS_DER_CONTEXT, 21u)           /* '95' */
#define TAG_KEY_TYPE URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)             /* '80' */
#define TAG_KEY_LENGTH URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)           /* '81' */
#define TAG_HOST_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u)              /* '84' */
#define DER_APPLICATION 0x40u
#define TAG_POINT URDOS_DER_TAG(DER_APPLICATION, 0x49u)               /* '5F49' */
#define AES_KEY_TYPE 0x88u
#define POINT_FORM 0x04u
#define PARAMETERS_RFU 0xF8u
#define VARIANT_RFU 0x02u
/* Table 6-18: KeyData of five keys of at most 32 octets; SHA-256 gives 32 a round. */
#define KEY_DATA_MAX (5u * 32u)
#define SHARED_MAX (2u * URDOS_SCP11_SECRET)
#define SHARED_INFO_MAX (3u + 3u * (1u + URDOS_SCP11_HOST_ID_MAX))

static bool one_octet(const urdos_der_item *item, uint8_t *out)
{
    if (item->length != 1u) {
        return false;
    }
    *out = item->value[0];
    return true;
}

urdos_sw urdos_scp11_request_read(const uint8_t *data, size_t len, uint8_t variant, uint8_t qualifiers, urdos_scp11_request *r)
{
    urdos_der_item item;
    urdos_der_item member;
    size_t at = 0u;
    size_t in = 0u;
    bool scp = false;
    bool qualifier = false;
    bool type = false;
    bool length = false;
    uint8_t takes;

    memset(r, 0, sizeof(*r));
    if (data == NULL || urdos_der_in_next(data, len, &at, &item) != URDOS_DER_IN_ITEM || item.tag != TAG_CRT) {
        return URDOS_SW_INCORRECT_DATA;
    }
    r->crt = item.whole;
    r->crt_len = item.whole_length;
    while (urdos_der_in_next(item.value, item.length, &in, &member) == URDOS_DER_IN_ITEM) {
        bool ok;

        if (member.tag == TAG_SCP && !scp) {
            ok = member.length == 2u && member.value[0] == URDOS_SCP11_IDENTIFIER;
            r->parameters = ok ? member.value[1] : (uint8_t)0u;
            scp = ok;
        } else if (member.tag == TAG_QUALIFIER && !qualifier) {
            ok = qualifier = one_octet(&member, &r->qualifier);
        } else if (member.tag == TAG_KEY_TYPE && !type) {
            ok = type = one_octet(&member, &r->key_type);
        } else if (member.tag == TAG_KEY_LENGTH && !length) {
            ok = length = one_octet(&member, &r->key_len);
        } else if (member.tag == TAG_HOST_ID && r->host_id == NULL) {
            ok = member.length != 0u && member.length <= URDOS_SCP11_HOST_ID_MAX;
            r->host_id = member.value;
            r->host_id_len = member.length;
        } else {
            ok = false;
        }
        if (!ok) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (in != item.length || !scp || !qualifier || !type || !length) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (urdos_der_in_next(data, len, &at, &item) != URDOS_DER_IN_ITEM || item.tag != TAG_POINT || at != len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    r->epk_oce = item.value;
    r->epk_oce_len = item.length;
    /* Table 6-2: b2 b1 the variant ('10' RFU), b3 the identifiers, b8 to b4 RFU (0). */
    if ((r->parameters & PARAMETERS_RFU) != 0u || (r->parameters & URDOS_SCP11_VARIANT_MASK) != variant ||
        (r->parameters & URDOS_SCP11_VARIANT_MASK) == VARIANT_RFU) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 6.5.2.3: "if bit 3 is not set and tag '84' (Host ID) is present within tag 'A6', then an error shall be returned". */
    if (((r->parameters & URDOS_SCP11_WITH_IDS) != 0u) != (r->host_id != NULL)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    takes = (uint8_t)((r->qualifier == URDOS_SCP11_QUALIFIER_MAC)          ? URDOS_SCP11_TAKES_MAC
            : (r->qualifier == URDOS_SCP11_QUALIFIER_ENC)        ? URDOS_SCP11_TAKES_ENC
            : (r->qualifier == URDOS_SCP11_QUALIFIER_C_DEC)      ? URDOS_SCP11_TAKES_C_DEC
            : (r->qualifier == URDOS_SCP11_QUALIFIER_C_DEC_RMAC) ? URDOS_SCP11_TAKES_C_DEC_RMAC
                                                                 : 0u);
    if ((takes & qualifiers) == 0u || r->key_type != AES_KEY_TYPE || (r->key_len != 16u && r->key_len != 24u && r->key_len != 32u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 5.1: "uncompressed encoding ... the value shall start with the coding identifier byte '04'". */
    if (r->epk_oce_len != URDOS_SCP11_POINT || r->epk_oce[0] != POINT_FORM) {
        return URDOS_SW_INCORRECT_DATA;
    }
    return URDOS_SW_OK;
}

static size_t lv(uint8_t *out, const uint8_t *v, size_t n)
{
    out[0] = (uint8_t)n;
    if (n != 0u) {
        memcpy(&out[1], v, n);
    }
    return 1u + n;
}

/* '5F49', the length on one octet (a point of 65), the point. */
static size_t point_tlv(uint8_t *out, const uint8_t *p, size_t n)
{
    out[0] = 0x5Fu;
    out[1] = 0x49u;
    out[2] = (uint8_t)n;
    memcpy(&out[3], p, n);
    return 3u + n;
}

bool urdos_scp11_open(urdos_scp03 *channel, const uint8_t *shs, size_t shs_len, const urdos_scp11_request *r, const uint8_t *id1, size_t id1_len,
                      const uint8_t *id2, size_t id2_len, const uint8_t *card_point, size_t card_point_len, bool authenticated,
                      uint8_t receipt[URDOS_SCP11_RECEIPT], uint8_t *s_dek)
{
    uint8_t input[SHARED_INFO_MAX];
    uint8_t key_data[KEY_DATA_MAX];
    uint8_t mac_input[256u + 2u * (3u + URDOS_SCP11_POINT)];
    uint8_t mac[URDOS_SCP11_RECEIPT];
    size_t n = 0u;
    size_t m = 0u;
    size_t l;
    uint8_t level;
    bool ok;

    if (channel == NULL || shs == NULL || shs_len == 0u || shs_len > SHARED_MAX || r == NULL || card_point == NULL ||
        card_point_len != URDOS_SCP11_POINT || r->crt_len > 256u || (id1 == NULL && id1_len != 0u) || id1_len > URDOS_SCP11_HOST_ID_MAX ||
        id2_len > URDOS_SCP11_HOST_ID_MAX || (r->key_len != 16u && r->key_len != 24u && r->key_len != 32u)) {
        return false;
    }
    l = r->key_len;
    /* Clause 3.1.2 (TR-03111 v2.1 clause 4.3.3): Hi = SHA-256(ShS || counter || SharedInfo), urdos_x963_kdf_sha256. */
    input[n++] = r->qualifier;
    input[n++] = r->key_type;
    input[n++] = r->key_len;
    /* Clause 6.5.2.3: with b3 "HostID-LV, SIN-LV, and SDIN-LV" (SCP11a, b), "HostID-LV and Card Group ID-LV" (SCP11c). */
    if ((r->parameters & URDOS_SCP11_WITH_IDS) != 0u) {
        n += lv(&input[n], r->host_id, r->host_id_len);
        n += lv(&input[n], id1, id1_len);
        if (id2 != NULL) {
            n += lv(&input[n], id2, id2_len);
        }
    }
    ok = urdos_x963_kdf_sha256(shs, shs_len, input, n, key_data, 5u * l);
    urdos_wipe(input, sizeof(input));
    /* Table 6-19: the receipt over the 'A6' TLV as received, '5F49' ePK.OCE.ECKA, '5F49' of the card's point. */
    if (ok) {
        memcpy(mac_input, r->crt, r->crt_len);
        m = r->crt_len;
        m += point_tlv(&mac_input[m], r->epk_oce, r->epk_oce_len);
        m += point_tlv(&mac_input[m], card_point, card_point_len);
        ok = urdos_aes_cmac(key_data, l, mac_input, m, mac, sizeof(mac));
    }
    if (ok) {
        /* Table 6-18: 1 to L the receipt key, then S-ENC, S-MAC, S-RMAC, S-DEK. */
        urdos_scp03_terminate(channel);
        memcpy(channel->s_enc, &key_data[l], l);
        memcpy(channel->s_mac, &key_data[2u * l], l);
        memcpy(channel->s_rmac, &key_data[3u * l], l);
        if (s_dek != NULL) {
            memcpy(s_dek, &key_data[4u * l], l);
        }
        channel->key_len = (uint8_t)l;
        /* Clause 5.3.2: "The MAC chaining value of the first APDU command ... shall be set to the value of the receipt". */
        memcpy(channel->chaining, mac, URDOS_SCP11_RECEIPT);
        memcpy(receipt, mac, URDOS_SCP11_RECEIPT);
        /* Clauses 4.7 and 5.3.2, the levels: '34' C-MAC R-MAC; '3C' with C-DECRYPTION and R-ENCRYPTION; '1C' C-MAC
         * and C-DECRYPTION; '74' C-MAC, C-DECRYPTION and R-MAC (clause 5.3.2, SCP11c). */
        level = (uint8_t)((r->qualifier == URDOS_SCP11_QUALIFIER_MAC)   ? (uint8_t)(URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC)
                : (r->qualifier == URDOS_SCP11_QUALIFIER_ENC) ? (uint8_t)(URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION | URDOS_SCP03_R_MAC |
                                                                          URDOS_SCP03_R_ENCRYPTION)
                : (r->qualifier == URDOS_SCP11_QUALIFIER_C_DEC) ? (uint8_t)(URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION)
                                                                : (uint8_t)(URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION | URDOS_SCP03_R_MAC));
        channel->i = URDOS_SCP03_I_RMAC_RENC;
        channel->level = level;
        channel->session_level = level;
        channel->next_level = level;
        channel->counter = 0u;
        channel->protocol = URDOS_SCP11_IDENTIFIER;
        channel->not_authenticated = !authenticated;
        channel->state = URDOS_SCP03_OPEN;
    }
    urdos_wipe(key_data, sizeof(key_data));
    urdos_wipe(mac, sizeof(mac));
    urdos_wipe(mac_input, sizeof(mac_input));
    return ok;
}
