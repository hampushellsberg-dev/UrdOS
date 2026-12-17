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

/* UrdOS: the parts of a subscription concealed identifier, for an IMSI and for a NAI. See urdos/suci.h for the clauses. */
#include <string.h>

#include "urdos/der_out.h"
#include "urdos/suci.h"
#include "urdos/suci_hybrid.h"

#define TAG_SCHEME_LIST 0xA0u
#define TAG_KEY_LIST 0xA1u
#define TAG_KEY_ID 0x80u
#define TAG_KEY 0x81u
#define NEVER_WRITTEN 0xFFu
#define FILLER 0x0Fu

bool urdos_identity_context_known(uint8_t p2)
{
#define URDOS_CONTEXT_KNOWN(value, name, built) \
    if (p2 == (value)) {                        \
        return true;                            \
    }
    URDOS_IDENTITY_CONTEXT_TABLE(URDOS_CONTEXT_KNOWN)
#undef URDOS_CONTEXT_KNOWN
    return false;
}

bool urdos_identity_context_built(uint8_t p2)
{
#define URDOS_CONTEXT_BUILT(value, name, built) \
    if (p2 == (value)) {                        \
        return (built);                         \
    }
    URDOS_IDENTITY_CONTEXT_TABLE(URDOS_CONTEXT_BUILT)
#undef URDOS_CONTEXT_BUILT
    return false;
}

bool urdos_suci_supi_format_built(uint8_t first_byte)
{
#define URDOS_FORMAT_BUILT(value, name, built) \
    if (first_byte == (value)) {               \
        return (built);                        \
    }
    URDOS_SUCI_SUPI_FORMAT_TABLE(URDOS_FORMAT_BUILT)
#undef URDOS_FORMAT_BUILT
    return false;
}

bool urdos_suci_scheme_supported(uint8_t scheme)
{
    static const struct {
        uint8_t first;
        uint8_t last;
        bool built;
    } rows[] = {
#define URDOS_SUCI_ROW(first, last, name, built) { (first), (last), (built) },
        URDOS_SUCI_SCHEME_TABLE(URDOS_SUCI_ROW)
#undef URDOS_SUCI_ROW
    };
    size_t i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (scheme >= rows[i].first && scheme <= rows[i].last) {
            return rows[i].built;
        }
    }
    return false;
}

typedef struct {
    urdos_suci_reader *read;
    void *context;
} source;

/*
 * The data object that starts at *at and has to end by `end`: its tag and the place and length
 * of its value. The length is "coded according to ISO/IEC 8825-1": one byte below 128, or '81'
 * and one byte, or '82' and two.
 */
static bool object(const source *from, uint32_t end, uint32_t *at, uint8_t *tag, uint32_t *value, uint32_t *value_len)
{
    uint8_t head[2];
    uint8_t more[2];
    uint32_t len;

    if (end - *at < 2u || !from->read(from->context, *at, head, 2u)) {
        return false;
    }
    *at += 2u;
    len = head[1];
    if (head[1] == 0x81u || head[1] == 0x82u) {
        uint32_t count = head[1] & 0x0Fu;

        if (end - *at < count || !from->read(from->context, *at, more, count)) {
            return false;
        }
        *at += count;
        len = (count == 1u) ? more[0] : (((uint32_t)more[0] << 8) | more[1]);
    } else if (head[1] >= 0x80u) {
        return false;
    }
    if (len > end - *at) {
        return false;
    }
    *tag = head[0];
    *value = *at;
    *value_len = len;
    *at += len;
    return true;
}

/*
 * The Home Network Public Key List: entries of an identifier ('80', one byte) and a key ('81'),
 * counted from 1, and at least one of them. False for a list that is not made so. Otherwise
 * *found says whether the list has an entry with this index, and for one that has, the choice
 * holds its identifier and its key, or a key length of 0 for a key longer than any scheme takes.
 */
static bool key_at(const source *from, uint32_t list, uint32_t list_len, unsigned index, bool *found, urdos_suci_choice *choice)
{
    uint32_t end = list + list_len;
    uint32_t at = list;
    unsigned entry = 0u;

    *found = false;
    while (at < end) {
        uint32_t id;
        uint32_t id_len;
        uint32_t key;
        uint32_t key_len;
        uint8_t tag;

        if (!object(from, end, &at, &tag, &id, &id_len) || tag != TAG_KEY_ID || id_len != 1u ||
            !object(from, end, &at, &tag, &key, &key_len) || tag != TAG_KEY) {
            return false;
        }
        entry++;
        if (entry == index) {
            *found = true;
            choice->key_len = 0u;
            choice->key_offset = key;
            choice->key_full = key_len;
            if (!from->read(from->context, id, &choice->key_id, 1u)) {
                return false;
            }
            if (key_len <= URDOS_SUCI_KEY_MAX) {
                if (key_len != 0u && !from->read(from->context, key, choice->key, key_len)) {
                    return false;
                }
                choice->key_len = (uint8_t)key_len;
            }
        }
    }
    return entry != 0u;
}

void urdos_suci_choose(urdos_suci_reader *read, void *context, uint32_t size, urdos_suci_choice *choice)
{
    urdos_suci_choose_with(read, context, size, choice, false);
}

void urdos_suci_choose_with(urdos_suci_reader *read, void *context, uint32_t size, urdos_suci_choice *choice, bool hybrid)
{
    const source from = { read, context };
    uint8_t seen[32];
    uint32_t schemes = 0u;
    uint32_t schemes_len = 0u;
    uint32_t keys = 0u;
    uint32_t keys_len = 0u;
    uint32_t at = 0u;
    uint32_t i;
    bool key_list = false;
    bool selected = false;
    uint8_t selected_index = 0u;
    uint8_t tag;

    memset(choice, 0, sizeof(*choice));
    choice->use = URDOS_SUCI_NOT_CONFIGURED;
    /* TS 31.102 clause 4.4.11.8: the Protection Scheme Identifier List "shall always be present", pairs of an identifier and a key index. */
    if (read == NULL || !object(&from, size, &at, &tag, &schemes, &schemes_len) || tag != TAG_SCHEME_LIST || (schemes_len % 2u) != 0u) {
        return;
    }
    if (at < size) {
        uint8_t next;

        if (!read(context, at, &next, 1u)) {
            return;
        }
        if (next == TAG_KEY_LIST) {
            bool none;

            /* A key list that is there has to be one: a list the card cannot read is no reason to send the identifier in clear. */
            if (!object(&from, size, &at, &tag, &keys, &keys_len) || !key_at(&from, keys, keys_len, 0u, &none, choice)) {
                return;
            }
            key_list = true;
        } else if (next != NEVER_WRITTEN) {
            return;
        }
    }
    /* The highest priority first. Every pair is read: a scheme may be there once. */
    memset(seen, 0, sizeof(seen));
    for (i = 0u; i < schemes_len; i += 2u) {
        uint8_t pair[2];

        if (!read(context, schemes + i, pair, 2u) || (seen[pair[0] / 8u] & (1u << (pair[0] % 8u))) != 0u) {
            return;
        }
        seen[pair[0] / 8u] = (uint8_t)(seen[pair[0] / 8u] | (1u << (pair[0] % 8u)));
        /* "Protection Scheme identifier ... RFU, bit = 0" for b8 to b5: with one of them set it is no scheme the card has. */
        if (!selected && (pair[0] & 0xF0u) == 0u && urdos_suci_scheme_supported(pair[0]) &&
            (pair[0] != URDOS_SUCI_HYBRID_SCHEME || hybrid)) {
            selected = true;
            choice->scheme = pair[0];
            selected_index = pair[1];
        }
    }
    if (!selected) {
        return;
    }
    if (choice->scheme != URDOS_SUCI_NULL_SCHEME && selected_index != 0u && key_list) {
        bool found;

        if (!key_at(&from, keys, keys_len, selected_index, &found, choice)) {
            return;
        }
        if (found) {
            /* A key longer than any scheme takes is not correctly formatted for the one selected. */
            choice->use = (choice->key_len != 0u) ? URDOS_SUCI_USE_ECIES : URDOS_SUCI_NOT_CONFIGURED;
            /* The hybrid scheme's key is the X25519 key and the ML-KEM-768 one, 1216 octets, and no other. */
            if (choice->scheme == URDOS_SUCI_HYBRID_SCHEME) {
                choice->use = (choice->key_full == URDOS_SUCI_HYBRID_KEY_LEN) ? URDOS_SUCI_USE_HYBRID : URDOS_SUCI_NOT_CONFIGURED;
            }
            return;
        }
    }
    /* Configured so, or no key associated with the scheme: the null scheme, whose key identifier is 0 (TS 23.003 clause 2.2B). */
    choice->use = URDOS_SUCI_USE_NULL;
    choice->scheme = URDOS_SUCI_NULL_SCHEME;
    choice->key_id = 0u;
    choice->key_len = 0u;
}

bool urdos_supi_from_imsi(const uint8_t imsi[URDOS_IMSI_FILE_LEN], uint8_t mnc_digits, urdos_supi_imsi *supi)
{
    uint8_t digits[URDOS_IMSI_DIGITS_MAX];
    unsigned count = 0u;
    unsigned nibbles;
    unsigned i;
    unsigned msin_digits;

    /*
     * Byte 1 is the number of bytes that follow it. Byte 2: b3 to b1 '001' for an IMSI, b4 the
     * parity of the number of digits, b8 to b5 the first digit. Then two digits a byte, the
     * earlier one in the low nibble, and 'F' in what is not used.
     */
    if ((mnc_digits != 2u && mnc_digits != 3u) || imsi[0] < 1u || imsi[0] > URDOS_IMSI_FILE_LEN - 1u || (imsi[1] & 0x07u) != 0x01u) {
        return false;
    }
    nibbles = 2u * imsi[0] - 1u;
    for (i = 0u; i < nibbles; i++) {
        uint8_t byte = imsi[1u + (i + 1u) / 2u];
        uint8_t nibble = ((i + 1u) % 2u == 1u) ? (uint8_t)(byte >> 4) : (uint8_t)(byte & 0x0Fu);

        if (nibble == FILLER) {
            /* A filler is the last nibble of an IMSI with an even number of digits, and nothing else. */
            if (i != nibbles - 1u) {
                return false;
            }
            break;
        }
        if (nibble > 9u) {
            return false;
        }
        digits[count++] = nibble;
    }
    /* The parity bit says whether the number of digits is odd; MCC, MNC and at least one digit of the MSIN. */
    if (((imsi[1] >> 3) & 1u) != (count & 1u) || count < 3u + mnc_digits + 1u) {
        return false;
    }
    /* Octet 5: MCC digit 2 and digit 1. Octet 6: MNC digit 3, or '1111' for an MNC of two digits, and MCC digit 3. Octet 7: MNC digit 2 and digit 1. */
    supi->network[0] = (uint8_t)((digits[1] << 4) | digits[0]);
    supi->network[1] = (uint8_t)((((mnc_digits == 3u) ? digits[5] : FILLER) << 4) | digits[2]);
    supi->network[2] = (uint8_t)((digits[4] << 4) | digits[3]);
    /* TS 33.501 Annex C.3.1: the MSIN in packed BCD, and "1111" in bits 5 to 8 of the final octet for an odd number of digits. */
    msin_digits = count - 3u - mnc_digits;
    supi->msin_len = (uint8_t)((msin_digits + 1u) / 2u);
    memset(supi->msin, 0, sizeof(supi->msin));
    for (i = 0u; i < msin_digits; i++) {
        uint8_t digit = digits[3u + mnc_digits + i];

        supi->msin[i / 2u] = (uint8_t)(supi->msin[i / 2u] | ((i % 2u == 0u) ? digit : (unsigned)digit << 4));
    }
    if ((msin_digits % 2u) != 0u) {
        supi->msin[msin_digits / 2u] = (uint8_t)(supi->msin[msin_digits / 2u] | (FILLER << 4));
    }
    return true;
}

bool urdos_routing_indicator(const uint8_t file[URDOS_ROUTING_INDICATOR_LEN], uint8_t out[URDOS_ROUTING_INDICATOR_LEN])
{
    unsigned i;
    bool ended = false;
    unsigned digits = 0u;

    for (i = 0u; i < 4u; i++) {
        uint8_t nibble = (i % 2u == 0u) ? (uint8_t)(file[i / 2u] & 0x0Fu) : (uint8_t)(file[i / 2u] >> 4);

        if (nibble == FILLER) {
            ended = true;
        } else if (nibble > 9u || ended) {
            return false;
        } else {
            digits++;
        }
    }
    if (digits == 0u) {
        return false;
    }
    /* As the file has them: TS 31.102 clause 4.4.11.11 takes the coding of the two bytes from octets 8 and 9 of TS 24.501. */
    out[0] = file[0];
    out[1] = file[1];
    return true;
}

void urdos_suci_header(const urdos_supi_imsi *supi, const uint8_t routing[URDOS_ROUTING_INDICATOR_LEN], uint8_t scheme, uint8_t key_id,
                       uint8_t out[URDOS_SUCI_HEADER_LEN])
{
    /* TS 31.102 clause 7.5.2.1: byte 1 is octet 4 of the 5GS mobile identity, '01': type of identity SUCI, SUPI format IMSI. */
    out[0] = URDOS_SUCI_FORMAT_IMSI;
    memcpy(&out[1], supi->network, sizeof(supi->network));
    memcpy(&out[4], routing, URDOS_ROUTING_INDICATOR_LEN);
    /* Octet 10: the scheme in bits 4 to 1, "Bits 5-8 of octet 10 are spare and shall be coded as zero". Octet 11: the key identifier. */
    out[6] = scheme & 0x0Fu;
    out[7] = key_id;
}

bool urdos_supi_nai_kind(uint8_t tag, uint8_t *type, uint8_t *first_byte)
{
#define URDOS_NAI_KIND(nai_tag, nai_type, first, name) \
    if (tag == (nai_tag)) {                             \
        *type = (nai_type);                             \
        *first_byte = (first);                          \
        return true;                                    \
    }
    URDOS_SUPI_NAI_TABLE(URDOS_NAI_KIND)
#undef URDOS_NAI_KIND
    return false;
}

static bool alpha_digit(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

/* RFC 7542 clause 2.2: one character of utf8-atext (rtext: false) or utf8-rtext at `s`; its octets, 0 when there is none. */
static size_t character(const uint8_t *s, size_t len, bool atext)
{
    static const char specials[] = "!#$%&'*+-/=?^_`{|}~";

    /* Beyond ASCII: the octets of one character of UTF-8 (RFC 3629 clause 4), by the tree's one reader of it. */
    if (s[0] >= 0x80u) {
        return urdos_utf8_character(s, len);
    }
    if (alpha_digit(s[0]) || (atext && s[0] != 0u && strchr(specials, s[0]) != NULL)) {
        return 1u;
    }
    return 0u;
}

/* dot-string = string *("." string), string = 1*utf8-atext: no string is empty. */
static bool dot_string(const uint8_t *s, size_t len)
{
    size_t i = 0u;
    bool in_string = false;

    while (i < len) {
        size_t n;

        if (s[i] == '.') {
            if (!in_string) {
                return false;
            }
            in_string = false;
            i++;
            continue;
        }
        n = character(&s[i], len - i, true);
        if (n == 0u) {
            return false;
        }
        in_string = true;
        i += n;
    }
    return in_string;
}

/* utf8-realm = 1*( label "." ) label; a label begins and ends with utf8-rtext and has hyphens only inside. */
static bool realm_ok(const uint8_t *s, size_t len)
{
    size_t i = 0u;
    unsigned labels = 0u;
    bool in_label = false;
    bool last_rtext = false;

    while (i <= len) {
        size_t n;

        if (i == len || s[i] == '.') {
            if (!in_label || !last_rtext) {
                return false;
            }
            labels++;
            in_label = false;
            i++;
            continue;
        }
        if (s[i] == '-') {
            if (!in_label) {
                return false;
            }
            last_rtext = false;
            i++;
            continue;
        }
        n = character(&s[i], len - i, false);
        if (n == 0u) {
            return false;
        }
        in_label = true;
        last_rtext = true;
        i += n;
    }
    return labels >= 2u;
}

bool urdos_nai_split(const uint8_t *nai, size_t len, size_t *at)
{
    const uint8_t *sign = (len == 0u) ? NULL : (const uint8_t *)memchr(nai, '@', len);
    size_t place;

    if (sign == NULL) {
        return false;
    }
    place = (size_t)(sign - nai);
    /* Neither part can hold a second "@": it is no utf8-atext and no utf8-rtext. */
    if (!dot_string(nai, place) || !realm_ok(&nai[place + 1u], len - place - 1u)) {
        return false;
    }
    *at = place;
    return true;
}

typedef struct {
    uint8_t *out;
    size_t cap;
    size_t at;
    bool full;
} writer;

static void put(writer *w, const void *data, size_t len)
{
    if (w->full || len > w->cap - w->at) {
        w->full = true;
        return;
    }
    memcpy(&w->out[w->at], data, len);
    w->at += len;
}

static void put_text(writer *w, const char *text)
{
    put(w, text, strlen(text));
}

static void put_number(writer *w, unsigned value)
{
    char digits[4];
    size_t n = 0u;
    char reversed[4];

    do {
        reversed[n++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && n < sizeof(reversed));
    for (size_t i = 0u; i < n; i++) {
        digits[i] = reversed[n - 1u - i];
    }
    put(w, digits, n);
}

static void put_hex(writer *w, const uint8_t *data, size_t len)
{
    static const char hex[] = "0123456789ABCDEF";

    for (size_t i = 0u; i < len; i++) {
        char pair[2] = { hex[data[i] >> 4], hex[data[i] & 0x0Fu] };

        put(w, pair, sizeof(pair));
    }
}

size_t urdos_suci_nai(const urdos_suci_nai_parts *parts, uint8_t *out, size_t cap)
{
    writer w = { out, cap, 0u, false };

    put_text(&w, "type");
    put_number(&w, parts->type);
    put_text(&w, ".rid");
    put_text(&w, parts->routing);
    put_text(&w, ".schid");
    put_number(&w, parts->scheme);
    if (parts->scheme == URDOS_SUCI_NULL_SCHEME) {
        put_text(&w, ".userid");
        put(&w, parts->username, parts->username_len);
    } else {
        put_text(&w, ".hnkey");
        put_number(&w, parts->key_id);
        put_text(&w, ".ecckey");
        put_hex(&w, parts->eph_public, parts->eph_public_len);
        put_text(&w, ".cip");
        put_hex(&w, parts->cipher, parts->cipher_len);
        put_text(&w, ".mac");
        put_hex(&w, parts->mac, parts->mac_len);
    }
    put_text(&w, "@");
    put(&w, parts->realm, parts->realm_len);
    return w.full ? 0u : w.at;
}

void urdos_routing_digits(const uint8_t routing[2], char out[5])
{
    size_t n = 0u;

    /* As urdos_routing_indicator took them: the first digit in the low nibble of the first byte, '1111' after the last. */
    for (unsigned i = 0u; i < 4u; i++) {
        uint8_t nibble = (i % 2u == 0u) ? (uint8_t)(routing[i / 2u] & 0x0Fu) : (uint8_t)(routing[i / 2u] >> 4);

        if (nibble == FILLER) {
            break;
        }
        out[n++] = (char)('0' + nibble);
    }
    out[n] = '\0';
}

bool urdos_nid_digits(const uint8_t record[URDOS_NID_RECORD_LEN], char out[URDOS_NID_DIGITS])
{
    static const char hex[] = "0123456789ABCDEF";
    uint8_t mode = (uint8_t)(record[0] & 0x0Fu);

    /* Clause 4.4.12.3: '00' coordinated assignment option 1, '01' self assignment, '02' option 2. */
    if (mode > 0x02u) {
        return false;
    }
    out[0] = hex[mode];
    for (unsigned i = 0u; i < URDOS_NID_DIGITS - 1u; i++) {
        uint8_t byte = record[1u + i / 2u];

        out[1u + i] = hex[(i % 2u == 0u) ? (byte & 0x0Fu) : (byte >> 4)];
    }
    return true;
}

size_t urdos_msin_digits(const urdos_supi_imsi *supi, char out[URDOS_MSIN_DIGITS_MAX])
{
    size_t n = 0u;

    /* As urdos_supi_from_imsi packed them: the first digit in the low nibble, '1111' after the last of an odd count. */
    for (unsigned i = 0u; i < 2u * supi->msin_len && n < URDOS_MSIN_DIGITS_MAX; i++) {
        uint8_t nibble = (i % 2u == 0u) ? (uint8_t)(supi->msin[i / 2u] & 0x0Fu) : (uint8_t)(supi->msin[i / 2u] >> 4);

        if (nibble == FILLER) {
            break;
        }
        out[n++] = (char)('0' + nibble);
    }
    return n;
}

size_t urdos_suci_nswo_realm(const urdos_supi_imsi *supi, const char *nid, uint8_t *out, size_t cap)
{
    writer w = { out, cap, 0u, false };
    /* Octets 5 to 7 of the 5GS mobile identity: MCC digits 2|1, MNC digit 3 (or '1111')|MCC digit 3, MNC digits 2|1. */
    char mcc[3] = { (char)('0' + (supi->network[0] & 0x0Fu)), (char)('0' + (supi->network[0] >> 4)), (char)('0' + (supi->network[1] & 0x0Fu)) };
    uint8_t third = (uint8_t)(supi->network[1] >> 4);
    char mnc[3];

    if (third == FILLER) {
        mnc[0] = '0';
        mnc[1] = (char)('0' + (supi->network[2] & 0x0Fu));
        mnc[2] = (char)('0' + (supi->network[2] >> 4));
    } else {
        mnc[0] = (char)('0' + (supi->network[2] & 0x0Fu));
        mnc[1] = (char)('0' + (supi->network[2] >> 4));
        mnc[2] = (char)('0' + third);
    }
    put_text(&w, "5gc-nswo.");
    if (nid != NULL) {
        put_text(&w, "nid");
        put(&w, nid, URDOS_NID_DIGITS);
        put_text(&w, ".");
    }
    put_text(&w, "mnc");
    put(&w, mnc, sizeof(mnc));
    put_text(&w, ".mcc");
    put(&w, mcc, sizeof(mcc));
    put_text(&w, ".3gppnetwork.org");
    return w.full ? 0u : w.at;
}
