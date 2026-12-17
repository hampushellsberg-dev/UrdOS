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
 * UrdOS: GET IDENTITY. ETSI TS 102 221 v18.4 clause 11.1.23 has the command and leaves its
 * data to the application; 3GPP TS 31.102 v19.5 clause 7.5 is the USIM's. Built: the SUCI
 * context for a SUPI that is an IMSI and for one in the form of a NAI (service 130: a network
 * specific identifier, a Global Line or a Global Cable Identifier), with the null scheme and
 * the ECIES profiles A and B of 3GPP TS 33.501 v19.7 Annex C, computed by the card from the
 * files TCA Profile Package v3.4.1 Annex E names. The SUCI 5G NSWO context (service 142) for
 * a SUPI that is an IMSI, its NAI with the private network's identifier of EF NID when
 * service 146 is available (clauses 7.5.1.2 and 7.5.2.2, TS 23.003 v19.7 clause 28.7.12).
 */
#include <string.h>

#include "internal.h"
#include "urdos/aka.h"
#include "urdos/ecies.h"
#include "urdos/suci.h"
#include "urdos/suci_hybrid.h"

#define SERVICE_SUCI 124u         /* "Subscription identifier privacy support" */
#define SERVICE_SUCI_BY_USIM 125u /* "SUCI calculation by the USIM" */
#define SERVICE_SUPI_NAI 130u     /* "Support for SUPI of type NSI or GLI or GCI" */
#define SERVICE_NSWO 142u         /* "5G NSWO support" */
#define SERVICE_NID 146u          /* "Network Identifier for SNPN (NID)" */

#define FID_IMSI 0x6F07u
#define FID_AD 0x6FADu
#define DF_5GS 0x5FC0u
#define FID_ROUTING_INDICATOR 0x4F0Au
/* TS 31.102 v19.5 clause 4.4.11.10: EF.SUPI_NAI '4F09' in DF.5GS. */
#define FID_SUPI_NAI 0x4F09u
/* TCA Profile Package v3.4.1 clause 12.2: EF.SUCI_Calc_Info_USIM '4F01' in DF.SAIP '5FD0' of the USIM. */
#define DF_SAIP 0x5FD0u
#define FID_SUCI_CALC_INFO_USIM 0x4F01u
/* TS 31.102 v19.5 clause 4.4.12: DF SNPN '5FE0' of the USIM and its EF NID '4F02', a linear fixed EF of 6-byte records. */
#define DF_SNPN 0x5FE0u
#define FID_NID 0x4F02u

#define AD_LEN 4u
#define TAG_SUCI 0xA1u
/* A drawn ephemeral key that is none of the curve is drawn again; four in a row do not happen by chance. */
#define DRAWS_MAX 4u

/* The Protection Scheme Identifiers of the two profiles are the numbers the scheme functions know them by. */
_Static_assert(URDOS_SUCI_PROFILE_A == URDOS_ECIES_PROFILE_A && URDOS_SUCI_PROFILE_B == URDOS_ECIES_PROFILE_B, "scheme identifiers");
_Static_assert(URDOS_MSIN_BCD_MAX <= URDOS_ECIES_PLAIN_MAX, "an MSIN fits the scheme input");
/* The response holds 256 octets: the SUCI TLV's tag, a length of two octets, byte 1 and the NAI. */
_Static_assert(4u + URDOS_SUCI_NAI_MAX <= URDOS_RESPONSE_MAX, "a SUCI NAI fits the response");

typedef struct {
    const urdos_card *card;
    urdos_node ef;
} file_source;

static bool file_bytes(void *context, uint32_t offset, uint8_t *out, size_t len)
{
    const file_source *from = (const file_source *)context;

    return urdos_fs_read(from->card->fs, from->ef, offset, out, len);
}

/*
 * A file of the calculation (TCA v3.4.1 Annex E: "If one of these EFs is not present or the
 * content of these EFs is not valid ... this system application cannot perform the SUCI
 * calculation"): a transparent EF with this identifier in the directory, in the state in which
 * its content can be read. Its size, and 0 when there is no such file.
 */
static uint32_t file_of(const urdos_card *card, urdos_node directory, uint16_t fid, file_source *from)
{
    urdos_file_info info;

    from->card = card;
    from->ef = (directory == URDOS_NODE_NONE) ? URDOS_NODE_NONE : urdos_fs_child(card->fs, directory, fid);
    if (from->ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, from->ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT ||
        urdos_lifecycle_for_read(&info) != URDOS_SW_OK) {
        return 0u;
    }
    return info.size;
}

/* The first `len` bytes of such a file; false when it is not there, or shorter: the file system refuses a read beyond a file's end. */
static bool head_of(const urdos_card *card, urdos_node directory, uint16_t fid, uint8_t *out, size_t len)
{
    file_source from;

    return file_of(card, directory, fid, &from) != 0u && file_bytes(&from, 0u, out, len);
}

/* Bytes for the library's blinding come from the card's generator, as the ephemeral key does. */
static bool card_bytes(void *context, uint8_t *out, size_t len)
{
    return urdos_card_random((urdos_card *)context, out, len) == URDOS_SW_OK;
}

/* What a calculation leaves on the stack of the subscriber: wiped as one when the command is done, however it ended. */
typedef struct {
    uint8_t imsi[URDOS_IMSI_FILE_LEN];
    urdos_supi_imsi supi;
    uint8_t eph[URDOS_ECIES_PRIVATE_LEN];
    uint8_t output[URDOS_ECIES_OUTPUT_MAX];
    /* EF.SUPI_NAI as far as one TLV of the longest NAI reaches: a tag, a length of two octets, the NAI. */
    uint8_t nai_file[3u + URDOS_SUPI_NAI_MAX];
} workspace;

/*
 * The scheme output of profile A or B for `input` (TCA v3.4.1 clause 12.2, TS 33.501 Annex C.3.2):
 * in w->output, its length in *output_len.
 */
static urdos_sw conceal(urdos_card *card, const urdos_suci_choice *choice, workspace *w, const uint8_t *input, size_t input_len,
                        size_t *output_len)
{
    /*
     * TCA v3.4.1 clause 12.2: "The Home Network Public Key for Profile B is coded in
     * uncompressed format", and a key that "is not correctly formatted" is an error, never a
     * reason for the null scheme.
     */
    urdos_key_check key = (choice->scheme == URDOS_SUCI_PROFILE_B && choice->key_len != URDOS_P256_UNCOMPRESSED_LEN)
                              ? URDOS_KEY_NOT_ONE
                              : urdos_ecies_key_check(choice->scheme, choice->key, choice->key_len);
    urdos_sw sw = URDOS_SW_TECHNICAL_PROBLEM;
    unsigned draw;

    if (key == URDOS_KEY_NOT_ONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (key != URDOS_KEY_USABLE) {
        /* The library had no memory to look at the key: that says nothing about the USIM's configuration. */
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /*
     * TS 33.501 Annex C.3.2: "freshly generated ECC ... ephemeral public/private key pair" for
     * every SUCI. A draw that is no private key of the curve is followed by another.
     */
    for (draw = 0u; draw < DRAWS_MAX; draw++) {
        urdos_sw drawn = urdos_card_random(card, w->eph, sizeof(w->eph));

        if (drawn != URDOS_SW_OK) {
            sw = drawn;
            break;
        }
        if (urdos_ecies_conceal(choice->scheme, choice->key, choice->key_len, w->eph, card_bytes, card, input, input_len, w->output,
                                sizeof(w->output), output_len)) {
            sw = URDOS_SW_OK;
            break;
        }
    }
    return sw;
}

#if URDOS_HAS_SUCI_HYBRID
/*
 * The SUCI of scheme 0xC (urdos/suci_hybrid.h) in the port's memory (urdos_card.suci_hybrid): the key read from
 * the file, an ephemeral X25519 key and ML-KEM's m drawn in this command, the response made whole there, its
 * first URDOS_RESPONSE_MAX octets this command's data and the rest fetched by GET RESPONSE from where it lies.
 */
static urdos_sw calculate_hybrid(urdos_card *card, const urdos_suci_choice *choice, file_source *info, workspace *w,
                                 const uint8_t routing[URDOS_ROUTING_INDICATOR_LEN], urdos_response *resp)
{
    uint8_t *made = card->suci_hybrid;
    uint8_t *key = &card->suci_hybrid[URDOS_SUCI_HYBRID_RESPONSE_MAX];
    uint8_t m[32];
    size_t output_len = 0u;
    size_t total;
    urdos_suci_hybrid_verdict verdict;
    urdos_sw sw;

    if (!file_bytes(info, choice->key_offset, key, URDOS_SUCI_HYBRID_KEY_LEN)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Fresh for every SUCI, as Annex C.3.2 has the ephemeral key: both drawn here, in this command's transaction. */
    sw = urdos_card_random(card, w->eph, sizeof(w->eph));
    if (sw == URDOS_SW_OK) {
        sw = urdos_card_random(card, m, sizeof(m));
    }
    if (sw != URDOS_SW_OK) {
        urdos_wipe(m, sizeof(m));
        return sw;
    }
    verdict = urdos_suci_hybrid_conceal(key, w->eph, m, card_bytes, card, w->supi.msin, w->supi.msin_len, &made[12],
                                        URDOS_SUCI_HYBRID_OUTPUT_MAX, &output_len);
    urdos_wipe(m, sizeof(m));
    urdos_wipe(key, URDOS_SUCI_HYBRID_KEY_LEN);
    if (verdict != URDOS_SUCI_HYBRID_OK) {
        /* A key that is none is a configuration error (clause 7.5.1.1); no memory to look says nothing about it. */
        return (verdict == URDOS_SUCI_HYBRID_KEY) ? URDOS_SW_REFERENCED_DATA_NOT_FOUND : URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Clause 7.5.2.1: the SUCI TLV data object, tag 'A1', its length "coded according to ISO/IEC 8825-1": '82' and two octets. */
    made[0] = TAG_SUCI;
    made[1] = 0x82u;
    made[2] = (uint8_t)((URDOS_SUCI_HEADER_LEN + output_len) >> 8);
    made[3] = (uint8_t)(URDOS_SUCI_HEADER_LEN + output_len);
    urdos_suci_header(&w->supi, routing, choice->scheme, choice->key_id, &made[4]);
    total = 4u + URDOS_SUCI_HEADER_LEN + output_len;
    memcpy(resp->buf, made, URDOS_RESPONSE_MAX);
    resp->len = URDOS_RESPONSE_MAX;
    urdos_pending_more(card, &made[URDOS_RESPONSE_MAX], (uint16_t)(total - URDOS_RESPONSE_MAX));
    return URDOS_SW_OK;
}
#endif

/* The SUCI of the USIM at `adf` for an IMSI, as the response data of the command. */
static urdos_sw calculate(urdos_card *card, urdos_node adf, workspace *w, urdos_response *resp)
{
    uint8_t ad[AD_LEN];
    uint8_t routing_file[URDOS_ROUTING_INDICATOR_LEN];
    uint8_t routing[URDOS_ROUTING_INDICATOR_LEN];
    urdos_suci_choice choice;
    file_source info;
    uint32_t info_size;
    size_t output_len = 0u;

    /*
     * Clause 7.5.1.1: "In case the information required for the SUCI calculation as listed
     * above is not correctly configured in the USIM, the USIM shall return an error status
     * word". The IMSI and the length of its MNC, the Routing Indicator, the schemes and keys.
     */
    if (!head_of(card, adf, FID_IMSI, w->imsi, sizeof(w->imsi)) || !head_of(card, adf, FID_AD, ad, sizeof(ad)) ||
        /* Clause 4.2.18: b4 to b1 of byte 4 are the length of the MNC and b8 to b5 are RFU, so the whole byte is 2 or 3. */
        !urdos_supi_from_imsi(w->imsi, ad[3], &w->supi)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 4.4.11.11: with service 124 available "this file shall be present", and it "shall contain at least one valid digit". */
    if (!head_of(card, urdos_fs_child(card->fs, adf, DF_5GS), FID_ROUTING_INDICATOR, routing_file, sizeof(routing_file)) ||
        !urdos_routing_indicator(routing_file, routing)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    info_size = file_of(card, urdos_fs_child(card->fs, adf, DF_SAIP), FID_SUCI_CALC_INFO_USIM, &info);
    /* Scheme 0xC is one the card has only in a build with its code and on a card given its memory. */
    urdos_suci_choose_with((info_size != 0u) ? file_bytes : NULL, &info, info_size, &choice,
                           URDOS_HAS_SUCI_HYBRID != 0 && card->suci_hybrid != NULL);
    if (choice.use == URDOS_SUCI_NOT_CONFIGURED) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
#if URDOS_HAS_SUCI_HYBRID
    if (choice.use == URDOS_SUCI_USE_HYBRID) {
        return calculate_hybrid(card, &choice, &info, w, routing, resp);
    }
#endif
    if (choice.use == URDOS_SUCI_USE_NULL) {
        /* TS 33.501 Annex C.2: the output is the input. TS 24.501 Table 9.11.3.4.1: the MSIN in BCD. */
        memcpy(w->output, w->supi.msin, w->supi.msin_len);
        output_len = w->supi.msin_len;
    } else {
        urdos_sw sw = conceal(card, &choice, w, w->supi.msin, w->supi.msin_len, &output_len);

        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    /* Clause 7.5.2.1: the SUCI TLV data object, tag 'A1'; what an IMSI gives has a length of one byte. */
    resp->buf[0] = TAG_SUCI;
    resp->buf[1] = (uint8_t)(URDOS_SUCI_HEADER_LEN + output_len);
    urdos_suci_header(&w->supi, routing, choice.scheme, choice.key_id, &resp->buf[2]);
    memcpy(&resp->buf[2u + URDOS_SUCI_HEADER_LEN], w->output, output_len);
    resp->len = (uint16_t)(2u + URDOS_SUCI_HEADER_LEN + output_len);
    return URDOS_SW_OK;
}

/*
 * The response of a SUCI in NAI format: the SUCI TLV data object, tag 'A1', its length "coded according to ISO/IEC
 * 8825-1", byte 1 (`first`), then the NAI, which the caller wrote from resp->buf[4] on.
 */
static void frame_nai(urdos_response *resp, uint8_t first, size_t nai_len)
{
    size_t head;

    resp->buf[0] = TAG_SUCI;
    if (1u + nai_len < 0x80u) {
        resp->buf[1] = (uint8_t)(1u + nai_len);
        head = 2u;
        memmove(&resp->buf[3], &resp->buf[4], nai_len);
    } else {
        resp->buf[1] = 0x81u;
        resp->buf[2] = (uint8_t)(1u + nai_len);
        head = 3u;
    }
    resp->buf[head] = first;
    resp->len = (uint16_t)(head + 1u + nai_len);
}

/*
 * The SUCI of the USIM at `adf` in the SUCI 5G NSWO context (clause 7.5.2.2): "the SUCI in NAI format is coded as part
 * of 5GS mobile identity information element as defined in TS 24.501 Figure 9.11.3.4.4": byte 1 '01', then "an NAI
 * constructed as specified in clause 28.7.12 of TS 23.003": the username of clause 28.7.3 for an IMSI ("type0", the
 * Routing Indicator, the scheme, "userid<MSIN>" or the scheme output in hexadecimal digits) and the realm
 * "5gc-nswo[.nid<NID>].mnc<MNC>.mcc<MCC>.3gppnetwork.org". "If Service n°146 is 'available', the NID shall be part of
 * the SUCI NAI", from EF NID. The scheme input is the MSIN in packed BCD (clause 7.5.1.2 NOTE 2).
 */
static urdos_sw calculate_nswo(urdos_card *card, urdos_node adf, workspace *w, urdos_response *resp)
{
    uint8_t ad[AD_LEN];
    uint8_t routing_file[URDOS_ROUTING_INDICATOR_LEN];
    uint8_t routing[URDOS_ROUTING_INDICATOR_LEN];
    uint8_t nid_record[URDOS_NID_RECORD_LEN];
    char digits[5] = "0";
    char nid[URDOS_NID_DIGITS];
    char msin[URDOS_MSIN_DIGITS_MAX];
    uint8_t realm[64];
    size_t realm_len;
    urdos_suci_nai_parts parts;
    urdos_suci_choice choice;
    file_source info;
    uint32_t info_size;
    size_t nai_len;

    /* Clause 7.5.1.2: the MCC and MNC "when SUPI Type is IMSI", the Routing Indicator, the schemes and keys, the SUPI. */
    if (!head_of(card, adf, FID_IMSI, w->imsi, sizeof(w->imsi)) || !head_of(card, adf, FID_AD, ad, sizeof(ad)) ||
        !urdos_supi_from_imsi(w->imsi, ad[3], &w->supi)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!head_of(card, urdos_fs_child(card->fs, adf, DF_5GS), FID_ROUTING_INDICATOR, routing_file, sizeof(routing_file)) ||
        !urdos_routing_indicator(routing_file, routing)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    urdos_routing_digits(routing, digits);
    /* "Network Identifier for SNPN (NID) (NOTE 3)": with service 146 EF NID "shall be present"; its first record. */
    if (urdos_naa_service(card, adf, SERVICE_NID) && (card->features->functions & URDOS_FUNCTION_NETWORK_ID) == 0u) {
        /* A build without the function, and the service set again after the installation cleared it. */
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if (urdos_naa_service(card, adf, SERVICE_NID)) {
        urdos_node ef = urdos_fs_child(card->fs, urdos_fs_child(card->fs, adf, DF_SNPN), FID_NID);
        urdos_file_info nid_info;

        if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &nid_info) || nid_info.kind != URDOS_FILE_EF_LINEAR_FIXED ||
            nid_info.record_length != URDOS_NID_RECORD_LEN || urdos_lifecycle_for_read(&nid_info) != URDOS_SW_OK ||
            !urdos_fs_read_record(card->fs, ef, 1u, nid_record) || !urdos_nid_digits(nid_record, nid)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
    }
    realm_len = urdos_suci_nswo_realm(&w->supi, urdos_naa_service(card, adf, SERVICE_NID) ? nid : NULL, realm, sizeof(realm));
    info_size = file_of(card, urdos_fs_child(card->fs, adf, DF_SAIP), FID_SUCI_CALC_INFO_USIM, &info);
    urdos_suci_choose((info_size != 0u) ? file_bytes : NULL, &info, info_size, &choice);
    if (choice.use == URDOS_SUCI_NOT_CONFIGURED || realm_len == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    memset(&parts, 0, sizeof(parts));
    parts.type = 0u; /* TS 23.003 v19.7 clause 2.2B: SUPI type 0, an IMSI */
    parts.routing = digits;
    parts.scheme = URDOS_SUCI_NULL_SCHEME;
    parts.realm = realm;
    parts.realm_len = realm_len;
    if (choice.use == URDOS_SUCI_USE_NULL) {
        parts.username = (const uint8_t *)msin;
        parts.username_len = urdos_msin_digits(&w->supi, msin);
    } else {
        size_t output_len = 0u;
        urdos_sw sw = conceal(card, &choice, w, w->supi.msin, w->supi.msin_len, &output_len);

        if (sw != URDOS_SW_OK) {
            return sw;
        }
        /* The ephemeral public key, the ciphertext as long as the input, the MAC tag (TS 33.501 v19.7 Annex C.3.2). */
        parts.scheme = choice.scheme;
        parts.key_id = choice.key_id;
        parts.eph_public = w->output;
        parts.eph_public_len = output_len - w->supi.msin_len - URDOS_ECIES_TAG_LEN;
        parts.cipher = &w->output[parts.eph_public_len];
        parts.cipher_len = w->supi.msin_len;
        parts.mac = &w->output[parts.eph_public_len + w->supi.msin_len];
        parts.mac_len = URDOS_ECIES_TAG_LEN;
    }
    nai_len = urdos_suci_nai(&parts, &resp->buf[4], URDOS_SUCI_NAI_MAX);
    urdos_wipe(msin, sizeof(msin));
    if (nai_len == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    frame_nai(resp, URDOS_SUCI_FORMAT_IMSI, nai_len);
    return URDOS_SW_OK;
}

/*
 * The SUCI of the USIM at `adf` for a SUPI in the form of a NAI (service 130), as the response data
 * of the command: the NAI of TS 23.003 v19.7 clause 28.7.3 (28.15.5 and 28.16.5 for a Global
 * Cable and a Global Line Identifier) after byte 1, as TS 31.102 v19.5 clause 7.5.2.1 and TS 24.501
 * v19.7 Figure 9.11.3.4.4 lay it out, the NAI "encoded as UTF-8 string".
 */
static urdos_sw calculate_nai(urdos_card *card, urdos_node adf, workspace *w, urdos_response *resp)
{
    urdos_node df_5gs = urdos_fs_child(card->fs, adf, DF_5GS);
    file_source file;
    uint32_t size = file_of(card, df_5gs, FID_SUPI_NAI, &file);
    uint32_t take = (size < sizeof(w->nai_file)) ? size : (uint32_t)sizeof(w->nai_file);
    uint32_t value_at;
    uint32_t value_len;
    uint8_t type;
    uint8_t first;
    size_t at;
    urdos_suci_nai_parts parts;
    char digits[5] = "0";
    size_t nai_len;

    /*
     * Clause 4.4.11.10: one TLV, '80', '81' or '82', its length "coded according to ISO/IEC
     * 8825-1" (in one octet, or '81' and one), its value the NAI. Anything else is a file "not
     * correctly configured" (clause 7.5.1.1), as are the other files of the calculation.
     */
    if (take < 2u || !file_bytes(&file, 0u, w->nai_file, take) || !urdos_supi_nai_kind(w->nai_file[0], &type, &first)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (w->nai_file[1] < 0x80u) {
        value_at = 2u;
        value_len = w->nai_file[1];
    } else if (w->nai_file[1] == 0x81u && take >= 3u) {
        value_at = 3u;
        value_len = w->nai_file[2];
    } else {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (value_len > URDOS_SUPI_NAI_MAX || value_at + value_len > take || !urdos_nai_split(&w->nai_file[value_at], value_len, &at)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    memset(&parts, 0, sizeof(parts));
    parts.type = type;
    parts.routing = digits;
    parts.scheme = URDOS_SUCI_NULL_SCHEME;
    parts.username = &w->nai_file[value_at];
    parts.username_len = at;
    parts.realm = &w->nai_file[value_at + at + 1u];
    parts.realm_len = value_len - at - 1u;
    /*
     * A Global Cable or a Global Line Identifier: "type3.rid0.schid0.userid<username>" and
     * "type2.rid0.schid0.userid<username>" (TS 23.003 v19.7 clauses 28.15.5 and 28.16.5; "the
     * null scheme shall be used if the SUPI type is a GLI or GCI", clause 2.2B), whatever the
     * other files say. A network specific identifier takes them as an IMSI does.
     */
    if (type == URDOS_SUPI_TYPE_NETWORK_SPECIFIC) {
        uint8_t routing_file[URDOS_ROUTING_INDICATOR_LEN];
        uint8_t routing[URDOS_ROUTING_INDICATOR_LEN];
        urdos_suci_choice choice;
        file_source info;
        uint32_t info_size;

        if (!head_of(card, df_5gs, FID_ROUTING_INDICATOR, routing_file, sizeof(routing_file)) || !urdos_routing_indicator(routing_file, routing)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        urdos_routing_digits(routing, digits);
        info_size = file_of(card, urdos_fs_child(card->fs, adf, DF_SAIP), FID_SUCI_CALC_INFO_USIM, &info);
        urdos_suci_choose((info_size != 0u) ? file_bytes : NULL, &info, info_size, &choice);
        if (choice.use == URDOS_SUCI_NOT_CONFIGURED) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (choice.use == URDOS_SUCI_USE_ECIES) {
            size_t output_len = 0u;
            urdos_sw sw;

            /* TS 33.501 v19.7 Annex C.3.1: the scheme input is the username, coded as TS 33.220 Annex B.2.1.2 has it (UTF-8). */
            if (at > URDOS_ECIES_PLAIN_MAX) {
                return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
            }
            sw = conceal(card, &choice, w, parts.username, at, &output_len);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            /* The scheme output is the ephemeral public key, the ciphertext as long as the username, and the MAC tag (Annex C.3.2). */
            parts.scheme = choice.scheme;
            parts.key_id = choice.key_id;
            parts.eph_public = w->output;
            parts.eph_public_len = output_len - at - URDOS_ECIES_TAG_LEN;
            parts.cipher = &w->output[parts.eph_public_len];
            parts.cipher_len = at;
            parts.mac = &w->output[parts.eph_public_len + at];
            parts.mac_len = URDOS_ECIES_TAG_LEN;
        }
    }
    /*
     * The NAI goes after the tag, a length of two octets and byte 1; a NAI that does not fit the
     * 256 octets of a response is a configuration no SUCI can come of (clause 7.5.1.1).
     */
    nai_len = urdos_suci_nai(&parts, &resp->buf[4], URDOS_SUCI_NAI_MAX);
    if (nai_len == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 7.5.2.1: the SUCI TLV data object, tag 'A1', its length "coded according to ISO/IEC 8825-1". */
    frame_nai(resp, first, nai_len);
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_get_identity(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    workspace w;
    urdos_node adf;
    urdos_sw sw;
    uint8_t context = URDOS_IDENTITY_CONTEXT_OF(cmd->p2);

    /* Clause 7.5.2: P1 is '00'; P2 is an identity context of Table 7.5.2-1, "All other codings are RFU"; b8 is '-'. */
    if (cmd->p1 != 0u || !urdos_identity_context_known(context)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Clause 7.5.1: "shall not be executable unless the USIM application has been selected and activated, and the current directory is the USIM ADF or any subdirectory under this ADF" */
    if (!urdos_usim_in_use(card, &adf)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "and a successful PIN verification procedure has been performed" */
    if (!urdos_naa_user_verified(card, adf)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* Clauses 7.5.1.1 and 7.5.1.2: service 124 not available, or the ME is to calculate (124 without 125): '69 85'. */
    if (!urdos_naa_service(card, adf, SERVICE_SUCI) || !urdos_naa_service(card, adf, SERVICE_SUCI_BY_USIM)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 7.5.1.2: and '69 85' in the SUCI 5G NSWO context when service 142 is not available. */
    if (context == URDOS_IDENTITY_SUCI_NSWO && !urdos_naa_service(card, adf, SERVICE_NSWO)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* A context of the table that this build does not have (URDOS_IDENTITY_CONTEXT_TABLE), or whose function it lacks. */
    if (!urdos_identity_context_built(context) ||
        (context == URDOS_IDENTITY_SUCI_NSWO && (card->features->functions & URDOS_FUNCTION_SUCI_NSWO) == 0u)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    /*
     * Clause 7.5.2.2 has the NSWO SUCI "When SUPI Type is IMSI" only, and clause 7.5.1.2 needs "MCC and MNC when SUPI
     * Type is IMSI": a USIM whose SUPI is a NAI (service 130) has not the information the context needs.
     */
    if (context == URDOS_IDENTITY_SUCI_NSWO) {
        sw = urdos_naa_service(card, adf, SERVICE_SUPI_NAI) ? URDOS_SW_REFERENCED_DATA_NOT_FOUND : calculate_nswo(card, adf, &w, resp);
        urdos_wipe(&w, sizeof(w));
        return sw;
    }
    /*
     * TCA v3.4.1 Annex E: with service 130 the SUPI is a NAI in EF.SUPI_NAI. With service 146 "the
     * NID shall be part of the SUCI NAI" (clause 7.5.2.1), and for a network specific identifier
     * "the realm part shall be identical to the realm part of the Network Specific Identifier ... In
     * SNPN scenarios, the realm part of the NAI may include MCC, MNC and the NID" (TS 23.003 v19.7
     * clause 28.7.3): the NID is in the realm as the profile wrote it, which the card keeps. A build
     * without the function answers URDOS_SW_FUNCTION_NOT_SUPPORTED when service 146 is there.
     */
    if (urdos_naa_service(card, adf, SERVICE_SUPI_NAI)) {
        if ((card->features->functions & URDOS_FUNCTION_NETWORK_ID) == 0u && urdos_naa_service(card, adf, SERVICE_NID)) {
            return URDOS_SW_FUNCTION_NOT_SUPPORTED;
        }
        sw = calculate_nai(card, adf, &w, resp);
    } else {
        sw = calculate(card, adf, &w, resp);
    }
    urdos_wipe(&w, sizeof(w));
    return sw;
}
