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
 * UrdOS: the secured packets of SMS-PP data download (core/include/urdos/ota.h).
 *
 * An ENVELOPE (SMS-PP DOWNLOAD) brings an SMS-DELIVER (TS 31.111 v19.4 clause 7.1.1.2); one of protocol identifier
 * '7F' and 8-bit data of class 2 (TS 23.038 v19 clause 4) whose user data header holds IEI '70' carries a command
 * packet (TS 31.115 v19 clause 4.2). Its receiving application is found by the TAR, and the packet is taken apart as
 * TS 102 225 v19 clauses 4.1 and 5 and TS 102 226 v19 clause 6.1 have it. Only a cryptographic checksum that verifies
 * authenticates the sender; over SMS-PP a packet from a sender the card cannot authenticate is answered with nothing,
 * and one that asks for a Proof of Receipt is then discarded whole (TS 31.115 v19 clause 4.2). The response packet goes
 * back as the UICC Acknowledgement of the envelope or by SEND SHORT MESSAGE (SMS-SUBMIT), as SPI2 b6 asks.
 */
#include <string.h>

#include "internal.h"
#include "lwm2m.h"
#include "urdos/cat.h"
#include "urdos/crypto.h"
#include "urdos/ctlv.h"
#include "urdos/mask.h"
#include "urdos/ota.h"
#include "urdos/ota_counter.h"
#include "urdos/rfm.h"
#include "urdos/sd_isdr.h"
#include "urdos/scp81.h"
#include "urdos/scws.h"
#include "urdos/tdea.h"
#include "urdos/toolkit.h"
#include "urdos/usim_toolkit.h"
#include "urdos/wipe.h"

/* The checksum input of a command packet holds a whole Response Packet too (response()). */
_Static_assert(sizeof(((urdos_ota_octets *)0)->input) >= URDOS_OTA_RESPONSE_MAX, "a Response Packet fits the checksum input");
_Static_assert(sizeof(((urdos_ota_octets *)0)->input) >= URDOS_OTA_SUBMIT_MAX, "an SMS TPDU fits the checksum input");
/* The first SM of a concatenated PoR is full: 8 octets of UDH and 132 of the Response Packet. */
_Static_assert(8u + URDOS_OTA_POR_FIRST == URDOS_OTA_SM_MAX && 6u + URDOS_OTA_POR_NEXT == URDOS_OTA_SM_MAX, "SMs of 140 octets");

static const urdos_ota_receiver *const no_receivers[] = { NULL };
const urdos_ota_receiver *const *urdos_ota_receivers = no_receivers;
static const urdos_ota_range_receiver *const no_range_receivers[] = { NULL };
const urdos_ota_range_receiver *const *urdos_ota_range_receivers = no_range_receivers;

#define CR 0x80u
/* TS 23.040 v19 clause 9.2.3.9: (U)SIM Data download. */
#define PID_DATA_DOWNLOAD 0x7Fu
/* TS 31.115 v19 clauses 4.2 and 4.4: the IEIs of the command and the response packet. */
#define IEI_COMMAND 0x70u
#define IEI_RESPONSE 0x71u
/* TS 31.115 v19 clauses 6.1 and 6.3: the CPI and the RPI of a packet over USSD; Annex A: the PFI's b2 b1 '01' and b3 the CCF. */
#define CPI_USSD 0x03u
#define RPI_USSD 0x04u
/* TS 102 225 v19 clause 7: the CPI and the RPI of the generic form over TCP/IP. */
#define CPI_GENERIC 0x01u
#define RPI_GENERIC 0x02u
#define PFI_FORMAT_MASK 0x03u
#define PFI_FORMATTED 0x01u
#define PFI_CCF 0x04u
/* TS 31.115 v19 clause 6: "The Data Coding Scheme of the USSD String ... shall be set to 0x96". */
#define DCS_USSD 0x96u
/* TS 102 223 v18.3 clause 8.17: the USSD string object, tag '0A': the DCS and the string. */
#define TAG_USSD_STRING 0x0Au
/* TS 102 223 v18.3 clause 8.5 (Cell Broadcast page, '0C', 88 octets); TS 31.115 v19 clauses 5.1, 5.2. */
#define TAG_CB_PAGE 0x0Cu
#define CB_PAGE_SIZE 88u
#define CB_HEADER 6u
#define CB_MID_FIRST 0x1080u
#define CB_MID_LAST 0x109Fu
/* TS 23.040 v19 clause 9.2.3.24: concatenated short messages, 8-bit and 16-bit reference number. */
#define IEI_CONCATENATED_8 0x00u
#define IEI_CONCATENATED_16 0x08u
/* TS 102 225 v19 Table 1: SPI, KIc, KID, TAR, CNTR and PCNTR before the RC/CC/DS. */
#define HEADER_FIXED 13u
/* CPL, CHL, SPI, KIc, KID and TAR: what comes before the part that may be ciphered (TS 31.115 v19 Table 1). */
#define CLEAR_PART 10u
/* TS 31.111 v19.4 clause 7.1.1.2: the UICC Acknowledgement, at most 128 octets. */
#define ACK_MAX 128u
/* The user data header '02 71 00', RPL, RHL, TAR, CNTR, PCNTR and the status: a response before its RC/CC/DS. */
#define RESPONSE_FIXED 16u
/* SEND SHORT MESSAGE (TS 102 223 v18.3 clause 6.6.9). */
#define SEND_SHORT_MESSAGE 0x13u

/* SPI (TS 102 225 v19 clause 5.1.1, and SPI2 b6 of TS 31.115 v19 clause 4.2). */
#define SPI1_CHECKSUM(spi) ((uint8_t)((spi) & 0x03u))
#define SPI1_CIPHER(spi) (((spi) & 0x04u) != 0u)
#define SPI1_COUNTER(spi) ((uint8_t)(((spi) >> 3) & 0x03u))
#define SPI2_POR(spi) ((uint8_t)((spi) & 0x03u))
#define SPI2_CHECKSUM(spi) ((uint8_t)(((spi) >> 2) & 0x03u))
#define SPI2_CIPHER(spi) (((spi) & 0x10u) != 0u)
#define SPI2_SUBMIT(spi) (((spi) & 0x20u) != 0u)
#define CHECKSUM_NONE 0u
#define CHECKSUM_RC 1u
#define CHECKSUM_CC 2u
#define CHECKSUM_DS 3u
#define COUNTER_HIGHER 2u
#define COUNTER_ONE_HIGHER 3u
#define POR_NONE 0u
#define POR_ON_ERROR 2u
#define POR_RESERVED 3u

typedef struct {
    const urdos_ota_receiver *receiver;
    /* The range receiver `receiver` is the base of, or NULL (core/include/urdos/ota.h). */
    const urdos_ota_range_receiver *range;
    /* KIc from the key set of the KIc's key version, KID and its checksum length from the KID's. */
    urdos_ota_keys keys;
    uint8_t spi1;
    uint8_t spi2;
    uint8_t kic;
    uint8_t kid;
    uint8_t tar[3];
    uint8_t counter[URDOS_OTA_COUNTER];
    /* The TP-OA of the SMS-DELIVER, the Service Centre address of the envelope (or none), the TP-PID and the TP-DCS. */
    uint8_t origin[12];
    uint8_t origin_len;
    uint8_t address[12];
    uint8_t address_len;
    uint8_t pid;
    uint8_t dcs;
    /*
     * What comes before RPL in the Response Packet and before CPL in what the checksum covers: over SMS the user data header
     * '02 71 00' of the response (TS 31.115 v19 clause 4.4) and nothing of the command's (clause 4.2); over USSD the RPI
     * '04' and the CPI '03' (clauses 6.1 and 6.3: "CPI, CPL and CHL shall be included in the calculation of the RC/CC/DS").
     */
    bool ussd;
    /* Over SMS-CB (TS 31.115 v19 clause 5): no response of any kind ("there is no response mechanism defined", 5.3). */
    bool cb;
    /*
     * The generic form of TS 102 225 v19 clauses 5.1, 5.2 and 7 (TCP/IP): CPI '01' and RPI '02', CPL, CHL and RPL in BER-TV
     * coding; `prefix` what the checksum covers before SPI (CPI, CPL and CHL as they came; TS 102 225 clause 7: "CPI, CPL
     * and CHL shall be included in the calculation of the RC/CC/DS").
     */
    bool generic;
    uint8_t prefix_len;
    uint8_t prefix[8];
    /*
     * A235: a short message the terminal stored in EF SMS (TS 31.130 v19.2.0 clause 6.2,
     * EVENT_FORMATTED_SMS_PP_UPD): for the toolkit applet of its TAR alone, no response of any kind; the
     * record's absolute number and status, the AID of the ADF its EF SMS is under (aid_len 0: DF Telecom).
     */
    bool upd;
    uint8_t record;
    uint8_t record_status;
    uint8_t aid_len;
    const uint8_t *aid;
    /*
     * What a toolkit applet's list shows of the message as last received, whatever the sequence number of that
     * segment (TS 31.130 v19.2.0 clause 6.2: "the TP-elements of the SMS TPDU and the Address ... shall
     * correspond to the ones in the last received Short Message"; for Cell Broadcast and USSD "the ones in the
     * last received" page or string): the SMS-DELIVER's first octet, TP-PID, TP-DCS and TP-SCTS, the envelope's
     * Address or the record's RP-OA, and the last Cell Broadcast page's header or the last USSD String's DCS,
     * PFI and CCF. The fields above them that the slot sets from the first segment are the Proof of Receipt's.
     */
    uint8_t first;
    uint8_t tp_pid;
    uint8_t tp_dcs;
    uint8_t scts[7];
    uint8_t sc_len;
    uint8_t sc[12];
    uint8_t head_len;
    uint8_t head[6];
} packet;

/* The bearers of a message in the slot (urdos_ota.cat_bearer). */
#define BEARER_SMS_PP 0u
#define BEARER_SMS_UPD 1u
#define BEARER_CB 2u
#define BEARER_USSD 3u

static uint8_t bearer_of(const packet *p)
{
    return p->upd ? BEARER_SMS_UPD : (p->cb ? BEARER_CB : (p->ussd ? BEARER_USSD : BEARER_SMS_PP));
}

/* The octets before RPL in a Response Packet: '02 71 00' over SMS, the RPI '04' over USSD. */
static uint16_t head_of(const packet *p)
{
    return (p->ussd || p->generic) ? 1u : 3u;
}

/* The octets of RPL: two over SMS and USSD (TS 31.115 v19 Tables 3 and 5), a BER-TV length in the generic form. */
static uint16_t rpl_width(const packet *p, uint16_t rpl)
{
    if (!p->generic) {
        return 2u;
    }
    return (rpl < 0x80u) ? 1u : ((rpl <= 0xFFu) ? 2u : 3u);
}

/*
 * Uncompressed 8-bit data or UCS2 of class 2 (TS 23.038 v19 clause 4), what the (U)SAT
 * Framework links of an unformatted concatenated message at least (TS 31.130 v19.2.0 clause
 * 6.2: "uncompressed 8 bit data or uncompressed UCS2 data"); group 1111 has no UCS2.
 */
static bool class_2_linkable(uint8_t dcs)
{
    if ((dcs & 0xF0u) == 0xF0u) {
        return (dcs & 0x07u) == 0x06u;
    }
    return (dcs & 0x80u) == 0u && (dcs & 0x33u) == 0x12u && ((dcs & 0x0Cu) == 0x04u || (dcs & 0x0Cu) == 0x08u);
}

/* TS 23.038 v19 clause 4: uncompressed 8-bit data of class 2, in the general data coding groups or in group 1111. */
static bool class_2_data(uint8_t dcs)
{
    if ((dcs & 0xF0u) == 0xF0u) {
        /* Bit 3 is reserved there and ignored. */
        return (dcs & 0x07u) == 0x06u;
    }
    /* Groups 00xx and 01xx: bit 5 clear (uncompressed), bit 4 set (a class), 8-bit data, class 2. */
    return (dcs & 0x80u) == 0u && (dcs & 0x3Fu) == 0x16u;
}

/*
 * The algorithm a KIc or a KID names for a key (TS 102 225 v19 clauses 5.1.2 and 5.1.3.1): b2b1 '10' AES
 * with b4b3 '00' (CBC for KIc, CMAC for KID), or '00' for the algorithm both entities know, the key's
 * (Annex A.2). Register page UX-38: b2b1 '01' with b4b3 '01' (triple DES in outer-CBC mode with two
 * keys) or '10' (with three keys), as TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1 (pages 14 and 15)
 * still define them; b4b3 '00' and '11', single DES, stay refused, and proprietary ones are not built.
 */
#define ALGORITHM_IMPLICIT 0x00u
#define ALGORITHM_AES 0x02u
#define ALGORITHM_TDEA_2KEY 0x05u
#define ALGORITHM_TDEA_3KEY 0x09u

static bool algorithm_named(uint8_t indicator)
{
    uint8_t a = (uint8_t)(indicator & 0x0Fu);

    return a == ALGORITHM_IMPLICIT || a == ALGORITHM_AES || a == ALGORITHM_TDEA_2KEY || a == ALGORITHM_TDEA_3KEY;
}

/*
 * Whether the key a KIc or a KID took is of the algorithm the indicator names: AES for b4..b1 '0010', triple DES of two
 * keys (16 octets) for '0101' and of three (24) for '1001', and either for '0000', the algorithm "associated with the
 * key" (Annex A.2). A triple DES bundle is one SP 800-67 Rev. 2 clause 3.1 allows (urdos_tdea_bundle_valid), never one
 * that is single DES.
 */
static bool key_named(uint8_t indicator, bool tdea, const uint8_t *key, uint8_t len)
{
    uint8_t a = (uint8_t)(indicator & 0x0Fu);

    if (tdea) {
        return urdos_tdea_bundle_valid(key, len)
               && (a == ALGORITHM_IMPLICIT || (a == ALGORITHM_TDEA_2KEY && len == URDOS_TDEA_KEY2) || (a == ALGORITHM_TDEA_3KEY && len == URDOS_TDEA_KEY3));
    }
    return (a == ALGORITHM_IMPLICIT || a == ALGORITHM_AES) && (len == 16u || len == 24u || len == 32u);
}

/* The block of the KIc's cipher: what the ciphered part comes in whole numbers of. */
static uint16_t cipher_block(const urdos_ota_keys *keys)
{
    return keys->kic_tdea ? (uint16_t)URDOS_TDEA_BLOCK : (uint16_t)URDOS_AES_BLOCK;
}

/* CBC with the chaining value zero under the KIc (clause 5.1.2: "The initial chaining value for CBC modes shall be zero"). */
static bool kic_cbc(const urdos_ota_keys *keys, bool decrypt, uint8_t *data, size_t len)
{
    if (keys->kic_tdea) {
        return urdos_tdea_cbc(keys->kic, keys->kic_len, decrypt, data, len, data);
    }
    /* A424: the KIc is a long-term key, masked under the command's masks (urdos/mask.h). */
    return urdos_mask_aes_cbc(keys->kic, keys->kic_len, decrypt, data, len, data);
}

/*
 * The CRC a KID names for a redundancy check (clause 5.1.3.2): b2b1 '01' CRC, or '00' for the one both
 * entities know, which for this card is CRC as well, with b4b3 '00' for CRC 16 and '01' for CRC 32.
 */
static bool crc_named(uint8_t kid, bool *wide)
{
    if (((kid & 0x03u) != 0x01u && (kid & 0x03u) != 0x00u) || (kid & 0x0Cu) > 0x04u) {
        return false;
    }
    *wide = (kid & 0x0Cu) == 0x04u;
    return true;
}

/* TS 102 226 v19 clause 8.2.1.3.2.4.2: each field of SPI1 at least the minimum's. A field of another parameter fails. */
static bool level_sufficient(const urdos_ota_receiver *r, uint8_t spi1)
{
    uint8_t min;

    if (r->msl_len == 0u) {
        return true;
    }
    if (r->msl_len != 2u || r->msl[0] != 0x01u) {
        return false;
    }
    min = r->msl[1];
    return (spi1 & 0x03u) >= (min & 0x03u) && (spi1 & 0x04u) >= (min & 0x04u) && (spi1 & 0x18u) >= (min & 0x18u);
}

/*
 * CRC 16 and CRC 32 of clause 5.1.3.2 (ISO/IEC 13239): the first bit of each octet the most significant term, the
 * register set to all ones and inverted at the end. Annex B's code is this register; its examples, '22 EC' and
 * '47 0B 99 F4' for '01 02 03 04 05', put the register's highest octet first.
 */
static uint32_t crc(const uint8_t *data, uint16_t len, bool wide)
{
    uint32_t value = wide ? 0xFFFFFFFFu : 0xFFFFu;
    uint32_t poly = wide ? 0xEDB88320u : 0x8408u;
    uint16_t i;
    unsigned bit;

    for (i = 0u; i < len; i++) {
        value ^= data[i];
        for (bit = 0u; bit < 8u; bit++) {
            value = (value & 1u) ? (value >> 1) ^ poly : value >> 1;
        }
    }
    return value ^ (wide ? 0xFFFFFFFFu : 0xFFFFu);
}

static uint8_t checksum_length(const packet *p, uint8_t kind)
{
    bool wide = false;

    if (kind == CHECKSUM_CC) {
        return p->keys.cc_len;
    }
    if (kind == CHECKSUM_RC && crc_named(p->kid, &wide)) {
        return wide ? 4u : 2u;
    }
    return 0u;
}

/* The RC or CC of `kind` over data into out, `out_len` octets: the length the KID's algorithm or CMAC key makes. */
static bool checksum(const packet *p, uint8_t kind, const uint8_t *data, uint16_t len, uint8_t *out, uint8_t out_len)
{
    bool wide = false;
    uint8_t i;

    if (kind == CHECKSUM_CC && p->keys.kid_tdea) {
        /*
         * Triple DES in outer-CBC mode as a cryptographic checksum (TS 102 225 v18.0.0 clause 5.1.3.1): CBC
         * with the chaining value zero, "If padding is required, the padding octets shall be coded hexadecimal
         * '00'. These octets shall not be included in the secured data"; the last block, all eight octets.
         */
        uint8_t mac[URDOS_TDEA_BLOCK];
        bool ok = out_len == p->keys.cc_len && out_len == URDOS_TDEA_BLOCK
                  && urdos_tdea_mac(p->keys.kid, p->keys.kid_len, URDOS_TDEA_PAD_ZEROS, data, len, mac);

        if (ok) {
            memcpy(out, mac, URDOS_TDEA_BLOCK);
        }
        urdos_wipe(mac, sizeof(mac));
        return ok;
    }
    if (kind == CHECKSUM_CC) {
        /* A424: so is the KID. */
        return out_len == p->keys.cc_len && urdos_mask_aes_cmac(p->keys.kid, p->keys.kid_len, data, len, out, out_len);
    }
    if (kind == CHECKSUM_RC && crc_named(p->kid, &wide) && out_len == (wide ? 4u : 2u)) {
        uint32_t value = crc(data, len, wide);

        for (i = 0u; i < out_len; i++) {
            out[i] = (uint8_t)(value >> (8u * (out_len - 1u - i)));
        }
        return true;
    }
    return false;
}

/* TS 102 225 v19 clause 5.1.4: the counter of the packet against the receiver's, a status of Table 5. */
static uint8_t counter_status(const packet *p, const uint8_t stored[URDOS_OTA_COUNTER])
{
    static const uint8_t highest[URDOS_OTA_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    uint8_t next[URDOS_OTA_COUNTER];
    int order = memcmp(p->counter, stored, URDOS_OTA_COUNTER);
    int i;

    /* "When the counter value reaches its maximum value the counter is blocked." */
    if (memcmp(stored, highest, URDOS_OTA_COUNTER) == 0) {
        return URDOS_OTA_CNTR_BLOCKED;
    }
    if (order <= 0) {
        return URDOS_OTA_CNTR_LOW;
    }
    if (SPI1_COUNTER(p->spi1) == COUNTER_ONE_HIGHER) {
        memcpy(next, stored, URDOS_OTA_COUNTER);
        for (i = (int)URDOS_OTA_COUNTER - 1; i >= 0; i--) {
            next[i]++;
            if (next[i] != 0u) {
                break;
            }
        }
        if (memcmp(p->counter, next, URDOS_OTA_COUNTER) != 0) {
            return URDOS_OTA_CNTR_HIGH;
        }
    }
    return URDOS_OTA_POR_OK;
}

/*
 * The longest additional response data that still goes out: a Response Packet of up to URDOS_OTA_POR_SEGMENTS_MAX SMs
 * when SMS-SUBMIT can carry it (asked for, or the way of a response too long for the acknowledgement, TS 31.115 v19
 * clause 4.1), else the acknowledgement's 128 octets; less the header, the checksum, and for a ciphered response the
 * room its padding may take.
 */
static uint16_t answer_cap(const urdos_card *card, const packet *p)
{
    uint16_t limit = (SPI2_SUBMIT(p->spi2) || urdos_terminal_offers(card, 4u, 2u)) ? URDOS_OTA_RESPONSE_MAX : ACK_MAX;
    uint16_t sum = checksum_length(p, SPI2_CHECKSUM(p->spi2));
    /* The generic form: RPL of three octets at most. */
    uint16_t w = p->generic ? 3u : 2u;
    uint16_t clear = (uint16_t)(head_of(p) + w + 4u);
    uint16_t fixed = (uint16_t)(head_of(p) + w + 11u);

    /*
     * Over USSD the response goes back in one USSD String, the UICC response of at most 182 octets (TS 31.111 v19.4 clause
     * 7.6.2) with its PFI: the card makes no response that needs a SEND USSD ('0C', TS 31.115 v19 clause 6.4). Over TCP/IP
     * the Response Packet goes back on the connection, as large as the card makes one.
     */
    if (p->ussd) {
        limit = URDOS_OTA_USSD_RESPONSE_MAX - 1u;
    } else if (p->generic) {
        limit = URDOS_OTA_RESPONSE_MAX;
    }
    if (SPI2_CIPHER(p->spi2)) {
        /* The head, RPL, RHL and TAR stay clear; CNTR to the end comes in whole blocks. */
        uint16_t block = cipher_block(&p->keys);
        uint16_t blocks = (uint16_t)((limit - clear) / block * block);

        return (uint16_t)(blocks - (fixed - clear) - sum);
    }
    return (uint16_t)(limit - fixed - sum);
}

/*
 * The response packet of TS 31.115 v19 clause 4.4 with its user data header into out: '02 71 00', RPL, RHL, TAR, CNTR,
 * PCNTR, status, RC/CC, additional response data and padding, ciphered as SPI2 asks. Its length; 0 past `cap`. A
 * Response Packet for concatenated SMS is the same octets (clause 4.5: the checksum over '02 71 00', RPL and RHL as
 * for one SM, ciphered before it is split), split when it is sent.
 */
static uint16_t response(urdos_card *card, const packet *p, uint8_t status, const uint8_t *data, uint16_t data_len, uint8_t *out,
                         uint16_t cap)
{
    uint8_t kind = SPI2_CHECKSUM(p->spi2);
    uint8_t sum_len = checksum_length(p, kind);
    uint8_t sum[16];
    uint8_t *input = card->ota_octets.input;
    uint16_t h = head_of(p);
    uint16_t w;
    uint16_t fixed;
    uint16_t clear;
    uint16_t pad = 0u;
    uint16_t total;
    uint16_t rpl;
    uint16_t n;

    if (SPI2_CIPHER(p->spi2)) {
        /* CNTR to the end of the data is ciphered (TS 102 225 v19 Table 4, note 1), in whole blocks. */
        uint16_t ciphered = (uint16_t)(7u + sum_len + data_len);
        uint16_t block = cipher_block(&p->keys);

        pad = (uint16_t)((block - ciphered % block) % block);
    }
    /* RPL counts from RHL to the end, RHL from TAR to the end of the RC/CC (TS 102 225 v19 Table 3). */
    rpl = (uint16_t)(1u + 10u + sum_len + data_len + pad);
    w = rpl_width(p, rpl);
    fixed = (uint16_t)(h + w + 11u);
    clear = (uint16_t)(h + w + 4u);
    total = (uint16_t)(fixed + sum_len + data_len + pad);
    if (total > cap || total > URDOS_OTA_RESPONSE_MAX) {
        return 0u;
    }
    if (p->ussd) {
        out[0] = RPI_USSD;
    } else if (p->generic) {
        out[0] = RPI_GENERIC;
    } else {
        out[0] = 0x02u;
        out[1] = IEI_RESPONSE;
        out[2] = 0x00u;
    }
    if (w == 1u) {
        out[h] = (uint8_t)rpl;
    } else if (w == 2u && p->generic) {
        out[h] = 0x81u;
        out[h + 1u] = (uint8_t)rpl;
    } else if (w == 3u) {
        out[h] = 0x82u;
        out[h + 1u] = (uint8_t)(rpl >> 8);
        out[h + 2u] = (uint8_t)rpl;
    } else {
        out[h] = (uint8_t)(rpl >> 8);
        out[h + 1u] = (uint8_t)rpl;
    }
    out[h + w] = (uint8_t)(10u + sum_len);
    memcpy(&out[h + w + 1u], p->tar, 3u);
    memcpy(&out[clear], p->counter, URDOS_OTA_COUNTER);
    out[h + w + 9u] = (uint8_t)pad;
    out[h + w + 10u] = status;
    if (data_len > 0u) {
        memcpy(&out[fixed + sum_len], data, data_len);
    }
    memset(&out[fixed + sum_len + data_len], 0, pad);
    if (sum_len > 0u) {
        /* The head, RPL and RHL are in the checksum (TS 31.115 v19 clauses 4.4 and 6.3), the checksum is not. */
        memcpy(input, out, fixed);
        n = (uint16_t)(data_len + pad);
        memcpy(&input[fixed], &out[fixed + sum_len], n);
        if (!checksum(p, kind, input, (uint16_t)(fixed + n), sum, sum_len)) {
            urdos_wipe(input, (size_t)(fixed + n));
            return 0u;
        }
        memcpy(&out[fixed], sum, sum_len);
        /* The plaintext of a response that goes out ciphered. */
        urdos_wipe(input, (size_t)(fixed + n));
        urdos_wipe(sum, sizeof(sum));
    }
    if (SPI2_CIPHER(p->spi2) && !kic_cbc(&p->keys, false, &out[clear], (size_t)(total - clear))) {
        return 0u;
    }
    return total;
}

/*
 * The SMS-SUBMITs of a Proof of Receipt (TS 23.040 v19 clause 9.2.2.2), the Response Packet of `len`
 * octets in ota_octets.response: to the originator of the command, with its TP-PID and TP-DCS. One
 * SM up to 140 octets; above, the octets after '02 71 00' over SMs of 132 and then 134 (TS 31.115
 * v19 clause 4.5), their reference the last octet of the command's CNTR. They wait for the slot.
 */
static bool owe_submit(urdos_card *card, const packet *p, uint16_t len)
{
    urdos_ota *ota = &card->ota;
    uint16_t segments = 1u;

    if (!urdos_terminal_offers(card, 4u, 2u)) {
        return false;
    }
    if (len > URDOS_OTA_SM_MAX) {
        segments = (uint16_t)(1u + (len - 3u - URDOS_OTA_POR_FIRST + URDOS_OTA_POR_NEXT - 1u) / URDOS_OTA_POR_NEXT);
    }
    if (segments > URDOS_OTA_POR_SEGMENTS_MAX) {
        return false;
    }
    ota->submit_len = len;
    ota->submit_segments = (uint8_t)segments;
    ota->submit_next = 0u;
    ota->submit_ref = p->counter[URDOS_OTA_COUNTER - 1u];
    memcpy(ota->submit_da, p->origin, p->origin_len);
    ota->submit_da_len = p->origin_len;
    ota->submit_pid = p->pid;
    ota->submit_dcs = p->dcs;
    memcpy(ota->address, p->address, p->address_len);
    ota->address_len = p->address_len;
    ota->submit_owed = true;
    return true;
}

/*
 * The response of a packet whose sender is authenticated, or of one that asked for none (TS 102 225 v19 clause 4.1
 * rules 2 and 3): nothing when SPI2 asks for no Proof of Receipt, or for one on error only and there was none; else
 * the response packet as the acknowledgement, or by SMS-SUBMIT.
 */
static urdos_sw deliver(urdos_card *card, const packet *p, uint8_t status, const uint8_t *data, uint16_t data_len, urdos_response *resp)
{
    uint8_t *out = card->ota_octets.response;
    uint16_t len;

    card->ota.last_status = status;
    memcpy(card->ota.last_tar, p->tar, sizeof(card->ota.last_tar));
    card->ota.last_ciphered = SPI1_CIPHER(p->spi1);
    /*
     * Clause 5.3: a (Secured) Response Packet over SMS-CB would go "via another bearer"; the card's receivers
     * send none. A235: nor for a short message stored in EF SMS, whose steps in TS 31.130 v19.2.0 clause 6.2
     * name no response and whose USATEnvelopeHandler comes with no EnvelopeResponseHandler (Table 2).
     */
    if (p->cb || p->upd || SPI2_POR(p->spi2) == POR_NONE || (SPI2_POR(p->spi2) == POR_ON_ERROR && status == URDOS_OTA_POR_OK)) {
        return URDOS_SW_OK;
    }
    len = response(card, p, status, data, data_len, out, URDOS_OTA_RESPONSE_MAX);
    /* What is not owed leaves no octets behind: the RP-ACK has its own copy. */
    if (len == 0u) {
        urdos_wipe(out, sizeof(card->ota_octets.response));
        return URDOS_SW_OK;
    }
    if (p->generic) {
        /* Over TCP/IP the Response Packet itself goes back on the connection (TS 102 225 v19 clause 7); left where it is. */
        resp->len = len;
        return URDOS_SW_OK;
    }
    if (p->ussd) {
        /* TS 31.111 v19.4 clause 7.6.2: the UICC response is the USSD String, its PFI and the Response Packet (Annex A). */
        resp->buf[0] = PFI_FORMATTED;
        memcpy(&resp->buf[1], out, len);
        resp->len = (uint16_t)(len + 1u);
        urdos_wipe(out, len);
        return URDOS_SW_OK;
    }
    if (SPI2_SUBMIT(p->spi2)) {
        if (!owe_submit(card, p, len)) {
            urdos_wipe(out, len);
        }
        return URDOS_SW_OK;
    }
    if (len > ACK_MAX) {
        /*
         * TS 31.115 v19 clauses 4.1 and 7, '0B': the acknowledgement says the response goes by SMS-SUBMIT, and it does,
         * in one SM or concatenated.
         */
        uint8_t brief[RESPONSE_FIXED + 16u + URDOS_AES_BLOCK];
        uint16_t brief_len = response(card, p, URDOS_OTA_RESPONSE_BY_SMS_SUBMIT, NULL, 0u, brief, sizeof(brief));

        if (brief_len == 0u || !owe_submit(card, p, len)) {
            urdos_wipe(out, len);
            return URDOS_SW_OK;
        }
        memcpy(resp->buf, brief, brief_len);
        resp->len = brief_len;
        return URDOS_SW_OK;
    }
    memcpy(resp->buf, out, len);
    resp->len = len;
    urdos_wipe(out, len);
    return URDOS_SW_OK;
}

/* The SMS TPDU's SMS-DELIVER (TS 23.040 v19 clause 9.2.2.1): the originating address, TP-PID, TP-DCS and the user data. */
static bool read_deliver(packet *p, const uint8_t *tpdu, uint16_t len, const uint8_t **ud, uint16_t *ud_len)
{
    uint16_t at = 1u;
    uint16_t oa;
    uint16_t udl;

    /* TP-MTI '00' (bits 0 and 1) and TP-UDHI (bit 6) set. */
    if (len < 3u || (tpdu[0] & 0x03u) != 0x00u || (tpdu[0] & 0x40u) == 0u) {
        return false;
    }
    /* TP-OA: the number of useful semi-octets, the type of address, the digits (clause 9.1.2.5). */
    oa = (uint16_t)(2u + (tpdu[at] + 1u) / 2u);
    if (oa > sizeof(p->origin) || (uint32_t)at + oa + 10u > len) {
        return false;
    }
    memcpy(p->origin, &tpdu[at], oa);
    p->origin_len = (uint8_t)oa;
    at = (uint16_t)(at + oa);
    p->pid = tpdu[at++];
    p->dcs = tpdu[at++];
    /* The first octet, TP-PID, TP-DCS and TP-SCTS of this SM as received, for a toolkit applet's list. */
    p->first = tpdu[0];
    p->tp_pid = p->pid;
    p->tp_dcs = p->dcs;
    memcpy(p->scts, &tpdu[at], 7u);
    /* TP-SCTS, seven octets; then TP-UDL, in octets for 8-bit data. */
    at = (uint16_t)(at + 7u);
    udl = tpdu[at++];
    if (udl > len - at) {
        return false;
    }
    *ud = &tpdu[at];
    *ud_len = udl;
    return true;
}

/* The key sets the packet needs, KIc from its version and KID from its own (Annex A.2); false when one is missing. */
static bool take_keys(urdos_card *card, packet *p)
{
    urdos_ota_keys set;

    bool ok = true;

    memset(&p->keys, 0, sizeof(p->keys));
    /* Each key of the algorithm its indicator names (key_named); a triple DES KID's checksum is its whole block. */
    if (SPI1_CIPHER(p->spi1)) {
        ok = p->receiver->keys(p->receiver, card, (uint8_t)(p->kic >> 4), &set) && set.kic_len <= sizeof(set.kic)
             && key_named(p->kic, set.kic_tdea, set.kic, set.kic_len);
        if (ok) {
            p->keys.kic_len = set.kic_len;
            p->keys.kic_tdea = set.kic_tdea;
            memcpy(p->keys.kic, set.kic, set.kic_len);
        }
    }
    if (ok && SPI1_CHECKSUM(p->spi1) == CHECKSUM_CC) {
        ok = p->receiver->keys(p->receiver, card, (uint8_t)(p->kid >> 4), &set) && set.kid_len <= sizeof(set.kid)
             && key_named(p->kid, set.kid_tdea, set.kid, set.kid_len)
             && (set.kid_tdea ? set.cc_len == URDOS_TDEA_BLOCK : (set.cc_len == 4u || set.cc_len == 8u));
        if (ok) {
            p->keys.kid_len = set.kid_len;
            p->keys.kid_tdea = set.kid_tdea;
            memcpy(p->keys.kid, set.kid, set.kid_len);
            p->keys.cc_len = set.cc_len;
        }
    }
    /* The receiver's copy, whether it was taken or not. */
    urdos_wipe(&set, sizeof(set));
    return ok;
}

/*
 * CNTR to the end of the secured data, deciphered when ciphered (TS 102 225 v19 Table 2, note 1), into `secured`, and
 * the checksum over CPL, CHL, the header but the checksum itself, and the secured data with its padding (TS 31.115 v19
 * clause 4.2). False when the packet does not open: it is discarded, a redundancy check that fails included.
 */
static bool open_packet(packet *p, const uint8_t *cmd, uint8_t sum_len, uint16_t secured_len, uint8_t *secured, uint8_t *input)
{
    uint16_t ciphered_len = (uint16_t)(URDOS_OTA_COUNTER + 1u + sum_len + secured_len);
    uint8_t want[16];
    bool ok = true;

    memcpy(secured, &cmd[CLEAR_PART], ciphered_len);
    if (SPI1_CIPHER(p->spi1)) {
        ok = kic_cbc(&p->keys, true, secured, ciphered_len);
    }
    if (ok && SPI1_CHECKSUM(p->spi1) != CHECKSUM_NONE) {
        /*
         * Over USSD the CPI goes first (TS 31.115 v19 clause 6.1), in the generic form the CPI and the BER-TV lengths as they
         * came (TS 102 225 v19 clause 7); over SMS nothing of the header but CPL and CHL (TS 31.115 clause 4.2).
         */
        uint16_t pre = 0u;

        if (p->generic) {
            memcpy(input, p->prefix, p->prefix_len);
            pre = (uint16_t)(p->prefix_len - 3u);
            memcpy(&input[p->prefix_len], &cmd[3], CLEAR_PART - 3u);
        } else {
            pre = p->ussd ? 1u : 0u;
            input[0] = CPI_USSD;
            memcpy(&input[pre], cmd, CLEAR_PART);
        }
        memcpy(&input[pre + CLEAR_PART], secured, URDOS_OTA_COUNTER + 1u);
        memcpy(&input[pre + CLEAR_PART + URDOS_OTA_COUNTER + 1u], &secured[URDOS_OTA_COUNTER + 1u + sum_len], secured_len);
        ok = checksum(p, SPI1_CHECKSUM(p->spi1), input, (uint16_t)(pre + CLEAR_PART + URDOS_OTA_COUNTER + 1u + secured_len), want, sum_len)
             && urdos_same_octets(want, &secured[URDOS_OTA_COUNTER + 1u], sum_len);
    }
    /* The padding PCNTR counts lies inside the secured data (rule 5 otherwise). */
    ok = ok && secured[URDOS_OTA_COUNTER] <= secured_len;
    if (ok) {
        memcpy(p->counter, secured, URDOS_OTA_COUNTER);
    }
    urdos_wipe(input, 8u + CLEAR_PART + URDOS_OTA_COUNTER + 1u + secured_len);
    urdos_wipe(want, sizeof(want));
    return ok;
}

/*
 * OMA SCWS V1.2.1 clause 14.3.1: "The TAR of the envelope SMS PP Data Download command must be the TAR of the
 * SCWS card application", 'B2 01 01' (TS 101 220 v19 Annex D, "SCWS"). The packet is opened as a domain's at
 * that TAR is (urdos_rfm_domain_receiver_find: the domain that carries it in its TAR list, its keys or its
 * closest ascendant's), as LW does for the LwM2M application; its secured data goes to the SCWS with the
 * domain whose keys secured it (SC's R4) and what the SMS-PP carried (urdos_ota_scws_origin), and the SCWS's
 * answer, the HTTP response of a lightweight administration command, is the Proof of Receipt's additional
 * response data ("The secure data field shall contain the proof of execution that is the HTTP response").
 */
static const uint8_t SCWS_TAR[3] = { 0xB2u, 0x01u, 0x01u };

void urdos_ota_scws_origin(const urdos_card *card, urdos_scp81_origin *out)
{
    const urdos_ota *ota = &card->ota;

    memset(out, 0, sizeof(*out));
    /* Clause 14.3.2.9.7: "extracted from the TP-Originating Address of the triggering message when available". */
    if (!ota->packet_sms || ota->packet_origin_len == 0u || ota->packet_origin_len > sizeof(out->oa)
        || ota->packet_address_len > sizeof(out->sc)) {
        return;
    }
    out->known = true;
    out->oa_len = ota->packet_origin_len;
    memcpy(out->oa, ota->packet_origin, ota->packet_origin_len);
    out->pid = ota->packet_pid;
    out->dcs = ota->packet_dcs;
    out->sc_len = ota->packet_address_len;
    memcpy(out->sc, ota->packet_address, ota->packet_address_len);
    memcpy(out->tar, ota->packet_tar, sizeof(out->tar));
}

static void scws_process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer,
                         uint16_t cap, uint16_t *answer_len)
{
    const urdos_rfm_receiver *store = (const urdos_rfm_receiver *)self;
    urdos_scp81_origin origin;
    size_t n;

    urdos_ota_scws_origin(card, &origin);
    n = urdos_scws_ota_from(card, store->key_domain, &origin, message, len, answer, cap);
    *answer_len = (n <= cap) ? (uint16_t)n : 0u;
}

static bool scws_receiver_find(urdos_card *card, const uint8_t tar[3], urdos_rfm_receiver *out)
{
    if (memcmp(tar, SCWS_TAR, sizeof(SCWS_TAR)) != 0 || !urdos_rfm_domain_receiver_find(card->fs, tar, out)) {
        return false;
    }
    out->base.process = scws_process;
    return true;
}

/*
 * A toolkit applet registered with the packet's TAR for EVENT_FORMATTED_SMS_PP_ENV (TS 31.130 v19.2.0 clause 6.2:
 * "the (U)SIM Toolkit Framework shall ... trigger the toolkit applet registered with the corresponding TAR" once
 * "the message has been successfully processed (deciphered and verified)"; TS 102 225 v19 clause 4.1). The packet
 * is opened with its associated domain's key sets and counters (urdos_rfm_applet_receiver); its processing hands
 * the applet the ENVELOPE (SMS-PP DOWNLOAD) again with the packet's data deciphered (TS 102 241 v18.1 clause 6.4:
 * the Secured Data of getSecuredDataOffset and getSecuredDataLength), and what the applet posts (clause 6.5) is the
 * Proof of Receipt's additional response data. The SMS-DELIVER is rebuilt from what the packet kept: TP-OA, TP-PID
 * and TP-DCS as they came, TP-SCTS zero (not kept), one user data header of the CPI ('70 00'), the Command Header
 * with its counter, PCNTR 0 (the padding taken off) and its checksum, then the data; a Service Centre address when
 * the envelope had one. Over SMS-PP only (the receiver is not looked for otherwise). A157, A210, A235, A237: over
 * every bearer but the generic form, each with its formatted event; the TP-elements (TP-SCTS included) and the
 * Address of the last SM received, and the whole of a concatenated message in one SMS TPDU of any length (the
 * runtime's EnvelopeHandler holds URDOS_OTA_APPLET_LIST_MAX); a Cell Broadcast message in one page TLV after the
 * last page's header, a USSD message in one USSD String after the last string's DCS, PFI and CCF and the CPI.
 */
typedef struct {
    urdos_rfm_receiver store; /* first: the callbacks find the rest from it */
    const uint8_t *cmd;       /* the Command Packet from CPL on: SPI, KIc, KID and TAR at cmd[3] */
    const uint8_t *secured;   /* its secured data, deciphered: counter, PCNTR, checksum, data */
    uint8_t sum_len;
    const packet *p;          /* The message as last received, its bearer */
    int16_t event;
} applet_receiver;

/*
 * A157, A210, A235, A237: the formatted event of a packet's bearer (TS 31.130 v19.2.0 clause 6.2 Table 1): an
 * SMS-PP download EVENT_FORMATTED_SMS_PP_ENV, a short message stored in EF SMS EVENT_FORMATTED_SMS_PP_UPD,
 * Cell Broadcast EVENT_FORMATTED_SMS_CB, USSD EVENT_FORMATTED_USSD; the generic form over TCP/IP none (0).
 */
static int16_t formatted_event(const packet *p)
{
    if (p->generic) {
        return 0;
    }
    return p->upd ? URDOS_USAT_EVENT_FORMATTED_SMS_PP_UPD
                  : (p->cb ? URDOS_USAT_EVENT_FORMATTED_SMS_CB : (p->ussd ? URDOS_USAT_EVENT_FORMATTED_USSD : URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV));
}

/* A COMPREHENSION-TLV length (TS 101 220 v19 Table 7.6, one to three octets) at list[*at]. */
static void put_length(uint8_t *list, uint32_t *at, uint32_t n)
{
    if (n > 0xFFu) {
        list[(*at)++] = 0x82u;
        list[(*at)++] = (uint8_t)(n >> 8);
    } else if (n > 0x7Fu) {
        list[(*at)++] = 0x81u;
    }
    list[(*at)++] = (uint8_t)n;
}

static void applet_process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer,
                           uint16_t cap, uint16_t *answer_len)
{
    const applet_receiver *a = (const applet_receiver *)self;
    const packet *p = a->p;
    uint8_t *list = card->ota_octets.input;
    uint32_t chl = HEADER_FIXED + (uint32_t)a->sum_len;
    /* The Command Packet as the applet reads it: CPL, CHL, the Command Header (PCNTR 0, the padding taken off), the data. */
    uint32_t cp = 2u + 1u + chl + len;
    uint32_t object;
    uint32_t at = 0u;
    uint8_t tag = 0xD1u;
    uint8_t object_tag = 0x8Bu;
    uint16_t sw;

    *answer_len = 0u;
    card->ota.applet_sw = 0u;
    if (p->cb) {
        /* The last page's header, then the whole message (TS 31.130 v19.2.0 clause 6.2: one Cell Broadcast page TLV). */
        object = CB_HEADER + cp;
        tag = 0xD2u;
        object_tag = 0x8Cu;
    } else if (p->ussd) {
        /* The last string's DCS, PFI and CCF, the CPI '03', then the whole (clause 6.2: one USSD String TLV). */
        object = p->head_len + 1u + cp;
        tag = 0xD9u;
        object_tag = 0x8Au;
    } else {
        /* An SMS-DELIVER: first octet, TP-OA, TP-PID, TP-DCS, TP-SCTS, TP-UDL, the UDH '02 70 00' and the whole. */
        object = 1u + p->origin_len + 2u + 7u + 1u + 3u + cp;
    }
    /* Device identities, an Address, the object with a length of three octets at most, an AID: within the list's room. */
    if (p->origin_len > sizeof(p->origin) || p->sc_len > sizeof(p->sc) || p->head_len > sizeof(p->head) || p->aid_len > 16u ||
        4u + 2u + p->sc_len + 4u + object + 2u + p->aid_len > sizeof(card->ota_octets.input) || (!p->cb && !p->ussd && p->origin_len == 0u)) {
        return;
    }
    /* Device identities (TS 102 223 v18 clause 8.7): network to UICC; for a stored message the record and its status. */
    list[at++] = 0x82u;
    list[at++] = 0x02u;
    list[at++] = p->upd ? p->record : 0x83u;
    list[at++] = p->upd ? p->record_status : 0x81u;
    /* The envelope's Address, or the RP-OA of the record (clause 6.2: "of the last UPDATE RECORD EFSMS APDU"). */
    if (!p->cb && !p->ussd && p->sc_len != 0u) {
        list[at++] = 0x86u;
        list[at++] = p->sc_len;
        memcpy(&list[at], p->sc, p->sc_len);
        at += p->sc_len;
    }
    list[at++] = object_tag;
    put_length(list, &at, object);
    if (p->cb || p->ussd) {
        memcpy(&list[at], p->head, p->head_len);
        at += p->head_len;
        if (p->ussd) {
            list[at++] = CPI_USSD;
        }
    } else {
        /* TS 23.040 v19 clause 9.2.2.1: TP-UDHI set; TP-UDL on one octet (clause 6.2), 'FF' past 255. */
        list[at++] = (uint8_t)(p->first | 0x40u);
        memcpy(&list[at], p->origin, p->origin_len);
        at += p->origin_len;
        list[at++] = p->tp_pid;
        list[at++] = p->tp_dcs;
        memcpy(&list[at], p->scts, 7u);
        at += 7u;
        list[at++] = (uint8_t)((3u + cp > 0xFFu) ? 0xFFu : 3u + cp);
        /* TS 31.115 v19 clause 4.2: UDHL, the CPI '70 00'; no concatenation element (clause 6.2). */
        list[at++] = 0x02u;
        list[at++] = 0x70u;
        list[at++] = 0x00u;
    }
    list[at++] = (uint8_t)((1u + chl + len) >> 8);
    list[at++] = (uint8_t)(1u + chl + len);
    list[at++] = (uint8_t)chl;
    memcpy(&list[at], &a->cmd[3], 7u);
    at += 7u;
    memcpy(&list[at], a->secured, URDOS_OTA_COUNTER);
    at += URDOS_OTA_COUNTER;
    list[at++] = 0x00u;
    memcpy(&list[at], &a->secured[URDOS_OTA_COUNTER + 1u], a->sum_len);
    at += a->sum_len;
    memcpy(&list[at], message, len);
    at += len;
    /* The AID of the ADF an EF SMS is under (clause 6.2: "present only if the EFSMS file updated is under an ADF"). */
    if (p->upd && p->aid_len != 0u) {
        list[at++] = 0xAFu;
        list[at++] = p->aid_len;
        memcpy(&list[at], p->aid, p->aid_len);
        at += p->aid_len;
    }
    /* 'D1', 'D2', 'D9': the BER-TLV tags of the downloads (TS 101 220 v19 clause 7.2, urdos/toolkit.h URDOS_ENVELOPE_TABLE). */
    sw = urdos_usat_trigger_tar(card, a->event, self->tar, tag, list, (uint16_t)at, answer, cap, answer_len);
    if (sw == URDOS_TK_NOT_TAKEN) {
        *answer_len = 0u;
    } else if (sw == URDOS_SW_TOOLKIT_BUSY || (sw & 0xFF00u) == 0x6F00u) {
        /* TS 31.130 v19.2.0 clause 6.1.1 ('6F XX') and TS 102 241 v18.1 clause 6.1.1 ('93 00'): the ENVELOPE's status (act()). */
        *answer_len = 0u;
        card->ota.applet_sw = sw;
    }
    urdos_wipe(list, at);
}

static bool applet_receiver_find(urdos_card *card, const packet *p, const uint8_t *cmd, uint8_t sum_len, applet_receiver *out)
{
    uint8_t msl[URDOS_TK_MSL_MAX];
    uint8_t msl_len = 0u;
    uint8_t aid[16];
    uint8_t aid_len = 0u;
    int16_t event = formatted_event(p);

    if (event == 0 || !urdos_usat_tar_applet(card, event, p->tar, msl, &msl_len, aid, &aid_len) ||
        !urdos_rfm_applet_receiver(card->fs, aid, aid_len, p->tar, msl, msl_len, &out->store)) {
        return false;
    }
    out->cmd = cmd;
    out->secured = card->ota_octets.secured;
    out->sum_len = sum_len;
    out->p = p;
    out->event = event;
    out->store.base.process = applet_process;
    return true;
}

/*
 * Whether the applet's counter of `version` has its record or a free one (urdos_ota_counter_room), so
 * that its write after the applet ran takes no other refusal than the store's. The reference is the RFM
 * store's (core/src/rfm.c counter_ref): the profile's file system, the instance's key domain, the TAR.
 */
static bool applet_counter_room(const urdos_ota_receiver *self, urdos_card *card, uint8_t version)
{
    const applet_receiver *r = (const applet_receiver *)(const void *)self;
    urdos_ota_counter_ref ref;

    ref.holder = (uint8_t)URDOS_OTA_HOLDER_PROFILE;
    ref.domain = r->store.key_domain;
    memcpy(ref.tar, self->tar, 3u);
    ref.version = version;
    return urdos_ota_counter_room(card, &ref);
}

/*
 * An opened packet, whose sender is authenticated or asked for no response (TS 102 225 v19 clause 4.1 rules 2 and 3):
 * the minimum security level, the key versions, the counter, then the receiving application.
 */
/*
 * A233: the Proof of Receipt of a packet whose last command was a PUSH that waits for the terminal. TS 102 226 v19
 * clause 9.1.3: "it shall be taken into account that the processing of the PUSH command will result in proactive
 * commands being issued"; TS 31.116 v19 clause 7.1: "the PUSH command result may be sent back in the additional
 * response data of a response packet using SMS-SUBMIT". Over SMS-PP with a PoR asked, the packet's header and the
 * session's additional response data wait (keys excepted) and the PoR goes by SMS-SUBMIT once the agent answers
 * (push_answered); a PoR asked in the acknowledgement makes it say '0B'. With no PoR, over another bearer, or with
 * more additional response data than is kept, the PoR is the session's as it stands, the PUSH's status '90 00'.
 */
static urdos_sw defer_push(urdos_card *card, const packet *p, const uint8_t *answer, uint16_t answer_len, urdos_response *resp)
{
    urdos_ota *ota = &card->ota;
    uint8_t brief[RESPONSE_FIXED + 16u + URDOS_AES_BLOCK];
    uint16_t brief_len;

    if (p->cb || p->ussd || p->generic || SPI2_POR(p->spi2) == POR_NONE || SPI2_POR(p->spi2) == POR_ON_ERROR
        || answer_len > URDOS_OTA_PUSH_ANSWER_MAX) {
        return deliver(card, p, URDOS_OTA_POR_OK, answer, answer_len, resp);
    }
    ota->push_compact = ota->push_format == 1u;
    ota->push_spi1 = p->spi1;
    ota->push_spi2 = p->spi2;
    ota->push_kic = p->kic;
    ota->push_kid = p->kid;
    memcpy(ota->push_tar, p->tar, sizeof(ota->push_tar));
    memcpy(ota->push_counter, p->counter, sizeof(ota->push_counter));
    memcpy(ota->push_origin, p->origin, p->origin_len);
    ota->push_origin_len = p->origin_len;
    memcpy(ota->push_address, p->address, p->address_len);
    ota->push_address_len = p->address_len;
    ota->push_pid = p->pid;
    ota->push_dcs = p->dcs;
    memcpy(ota->push_answer, answer, answer_len);
    ota->push_answer_len = (uint8_t)answer_len;
    ota->push_por = true;
    card->ota.last_status = URDOS_OTA_POR_OK;
    memcpy(card->ota.last_tar, p->tar, sizeof(card->ota.last_tar));
    card->ota.last_ciphered = SPI1_CIPHER(p->spi1);
    if (SPI2_SUBMIT(p->spi2)) {
        return URDOS_SW_OK;
    }
    brief_len = response(card, p, URDOS_OTA_RESPONSE_BY_SMS_SUBMIT, NULL, 0u, brief, sizeof(brief));
    if (brief_len != 0u) {
        memcpy(resp->buf, brief, brief_len);
        resp->len = brief_len;
    }
    urdos_wipe(brief, sizeof(brief));
    return URDOS_SW_OK;
}

/*
 * The PUSH's answer where the session left its status (TS 102 226 v19 Tables 5.1 and 5.10): in the compact format the
 * last status word and the response data after it; in the expanded format the last R-APDU, '23 02 90 00', with the data
 * and the status, the template's length made again. The data as kept when the form is not the one expected.
 */
static uint16_t push_patch(const urdos_ota *ota, urdos_sw sw, const uint8_t *data, uint8_t n, uint8_t *out)
{
    const uint8_t *a = ota->push_answer;
    uint16_t len = ota->push_answer_len;
    uint16_t head;
    uint16_t inner;
    uint16_t at = 0u;

    if (ota->push_compact && len == 3u && a[1] == 0x90u && a[2] == 0x00u) {
        out[0] = a[0];
        out[1] = (uint8_t)(sw >> 8);
        out[2] = (uint8_t)sw;
        memcpy(&out[3], data, n);
        return (uint16_t)(3u + n);
    }
    head = (len >= 2u && a[1] < 0x80u) ? 2u : ((len >= 3u && a[1] == 0x81u) ? 3u : ((len >= 4u && a[1] == 0x82u) ? 4u : 0u));
    if (ota->push_compact || head == 0u || a[0] != 0xABu || len < head + 4u || a[len - 4u] != 0x23u || a[len - 3u] != 2u
        || a[len - 2u] != 0x90u || a[len - 1u] != 0x00u) {
        memcpy(out, a, len);
        return len;
    }
    inner = (uint16_t)(len - head - 4u);
    out[at++] = 0xABu;
    if (inner + 4u + n < 0x80u) {
        out[at++] = (uint8_t)(inner + 4u + n);
    } else if (inner + 4u + n <= 0xFFu) {
        out[at++] = 0x81u;
        out[at++] = (uint8_t)(inner + 4u + n);
    } else {
        out[at++] = 0x82u;
        out[at++] = (uint8_t)((inner + 4u + n) >> 8);
        out[at++] = (uint8_t)(inner + 4u + n);
    }
    memcpy(&out[at], &a[head], inner);
    at = (uint16_t)(at + inner);
    out[at++] = 0x23u;
    out[at++] = (uint8_t)(n + 2u);
    memcpy(&out[at], data, n);
    at = (uint16_t)(at + n);
    out[at++] = (uint8_t)(sw >> 8);
    out[at++] = (uint8_t)sw;
    return at;
}

/*
 * The answer of a secured packet's PUSH, taken once the agent has it (urdos_bip_push_result), so the agent is free for the
 * next; with a PoR waiting for it, the PoR made under the keys of the packet's receiver as they are now (the MNO-SD's, at
 * a TAR of urdos_rfm_domain_receiver_find) and owed by SMS-SUBMIT. Keys gone, or no SMS-SUBMIT offered: no PoR.
 */
static void push_answered(urdos_card *card)
{
    urdos_ota *ota = &card->ota;
    urdos_rfm_receiver store;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t data[URDOS_BIP_PUSH_ANSWER_MAX];
    uint8_t n = 0u;
    uint16_t len;
    packet p;

    if (!ota->push_ours || ota->submit_owed || ota->owed_head < ota->owed_count
        || !urdos_bip_push_result(card, &sw, data, sizeof(data), &n)) {
        return;
    }
    ota->push_ours = false;
    if (!ota->push_por) {
        return;
    }
    ota->push_por = false;
    memset(&p, 0, sizeof(p));
    p.spi1 = ota->push_spi1;
    p.spi2 = ota->push_spi2;
    p.kic = ota->push_kic;
    p.kid = ota->push_kid;
    memcpy(p.tar, ota->push_tar, sizeof(p.tar));
    memcpy(p.counter, ota->push_counter, sizeof(p.counter));
    memcpy(p.origin, ota->push_origin, ota->push_origin_len);
    p.origin_len = ota->push_origin_len;
    memcpy(p.address, ota->push_address, ota->push_address_len);
    p.address_len = ota->push_address_len;
    p.pid = ota->push_pid;
    p.dcs = ota->push_dcs;
    if (urdos_card_has_files(card) && urdos_rfm_domain_receiver_find(card->fs, p.tar, &store)) {
        p.receiver = &store.base;
        if (take_keys(card, &p)) {
            len = push_patch(ota, sw, data, n, card->ota_octets.answer);
            len = response(card, &p, URDOS_OTA_POR_OK, card->ota_octets.answer, len, card->ota_octets.response, URDOS_OTA_RESPONSE_MAX);
            if (len != 0u && !owe_submit(card, &p, len)) {
                urdos_wipe(card->ota_octets.response, len);
            }
        }
    }
    urdos_wipe(card->ota_octets.answer, sizeof(card->ota_octets.answer));
    urdos_wipe(&p.keys, sizeof(p.keys));
    urdos_wipe(ota->push_answer, sizeof(ota->push_answer));
}

static urdos_sw act(urdos_card *card, packet *p, bool level, uint8_t sum_len, uint16_t secured_len, const uint8_t *secured,
                    urdos_response *resp)
{
    uint8_t kic_version = (uint8_t)(p->kic >> 4);
    uint8_t kid_version = (uint8_t)(p->kid >> 4);
    uint8_t version = 0u;
    bool counted = false;
    uint8_t stored[URDOS_OTA_COUNTER];
    uint8_t status = URDOS_OTA_POR_OK;
    uint8_t *answer = card->ota_octets.answer;
    uint16_t answer_len = 0u;
    uint16_t cap;
    urdos_sw sw;

    /* TS 102 226 v19 clause 6.1: rejected as "Insufficient Security Level". */
    if (!level) {
        /* A receiver silent on a security error sends nothing (OMA LwM2M Transport V1.2.2 clause 5.3.2). */
        return urdos_lwm2m_silent(p->receiver) ? URDOS_SW_OK : deliver(card, p, URDOS_OTA_INSUFFICIENT_SECURITY_LEVEL, NULL, 0u, resp);
    }
    /* A receiver that takes no new message now: '93 00' before its counter moves, and the sender retries. */
    if (urdos_lwm2m_busy(p->receiver, card)) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    if (SPI1_COUNTER(p->spi1) >= COUNTER_HIGHER) {
        /* One counter for each key version (Annex A.1): the KID's, or the KIc's when the KID names none. */
        version = (kid_version != 0u) ? kid_version : kic_version;
        /* A receiver of key indexes keeps one counter for the configuration (TS 31.114 v8.0.0 Table 5.2): version 0. */
        if (p->range != NULL && p->range->key_indexes) {
            version = 0u;
        }
        if ((version == 0u && (p->range == NULL || !p->range->key_indexes)) || p->receiver->counter == NULL || p->receiver->set_counter == NULL
            || !p->receiver->counter(p->receiver, card, version, stored)) {
            return URDOS_SW_OK;
        }
        status = counter_status(p, stored);
        /* The counter statuses '02' to '04' are security errors a silent receiver answers with nothing. */
        if (status != URDOS_OTA_POR_OK && urdos_lwm2m_silent(p->receiver)) {
            urdos_wipe(stored, sizeof(stored));
            return URDOS_SW_OK;
        }
        /*
         * Clause 5.1.4: the counter takes the packet's value once its checks are passed, in this command. For
         * a toolkit applet's packet after the applet ran, in the same command, unless it replied busy (below).
         */
        counted = status == URDOS_OTA_POR_OK;
        if (status == URDOS_OTA_POR_OK && p->receiver->process != applet_process &&
            !p->receiver->set_counter(p->receiver, card, version, p->counter)) {
            status = URDOS_OTA_INSUFFICIENT_MEMORY;
        }
        /* An applet's counter with no record to take it is refused before the applet runs, as any other's. */
        if (status == URDOS_OTA_POR_OK && p->receiver->process == applet_process && !applet_counter_room(p->receiver, card, version)) {
            status = URDOS_OTA_INSUFFICIENT_MEMORY;
        }
    }
    if (status == URDOS_OTA_POR_OK && p->receiver->process != NULL) {
        /* Nothing is owed while a packet is processed (the '93 00' above): its script's actions start a new list. */
        card->ota.owed_count = 0u;
        card->ota.owed_head = 0u;
        card->ota.submit_at = URDOS_OTA_SUBMIT_LAST;
        cap = answer_cap(card, p);
        card->ota.packet_spi1 = p->spi1;
        card->ota.packet_kic = p->kic;
        card->ota.packet_kid = p->kid;
        /* The TP-OA the LwM2M UICC Application hands its client with the request (core/src/lwm2m.c). */
        memcpy(card->ota.packet_origin, p->origin, p->origin_len);
        card->ota.packet_origin_len = p->origin_len;
        /* The rest of what the SMS-PP carried, for the SCWS's failure report. */
        card->ota.packet_sms = !p->cb && !p->ussd && !p->generic;
        card->ota.packet_pid = p->pid;
        card->ota.packet_dcs = p->dcs;
        memcpy(card->ota.packet_address, p->address, p->address_len);
        card->ota.packet_address_len = p->address_len;
        p->receiver->process(p->receiver, card, &secured[URDOS_OTA_COUNTER + 1u + sum_len], (uint16_t)(secured_len - secured[URDOS_OTA_COUNTER]),
                             answer, cap, &answer_len);
        if (answer_len > cap) {
            /* A receiver that wrote past its room broke its contract: what it answered is not sent. */
            answer_len = 0u;
        }
        /*
         * A157: the toolkit applet a formatted message triggered threw '6F XX' (TS 31.130 v19.2.0 clause
         * 6.1.1, "it shall be sent to the terminal") or replied busy (TS 102 241 v18.1 clause 6.1.1): that is
         * the ENVELOPE's status, with no Proof of Receipt. Busy, the counter is not written, so that the
         * sender's retry of the same packet is taken (TS 31.111 v19.4 clause 7.1.1.1: '93 00', "the ME shall
         * either retry the command or send back an RP-ERROR"); after '6F XX' the packet was processed and its
         * counter is written. The counter is written after the applet ran, its record's room asked before
         * (applet_counter_room); a write the store refuses there drops the whole command (core/src/tx.c).
         */
        if (p->receiver->process == applet_process) {
            uint16_t applet_sw = card->ota.applet_sw;

            card->ota.applet_sw = 0u;
            if (counted && applet_sw != URDOS_SW_TOOLKIT_BUSY && !p->receiver->set_counter(p->receiver, card, version, p->counter)) {
                status = URDOS_OTA_INSUFFICIENT_MEMORY;
                answer_len = 0u;
                applet_sw = 0u;
            }
            if (applet_sw != 0u) {
                card->ota.last_status = URDOS_OTA_POR_OK;
                memcpy(card->ota.last_tar, p->tar, sizeof(card->ota.last_tar));
                urdos_wipe(answer, sizeof(card->ota_octets.answer));
                urdos_wipe(stored, sizeof(stored));
                return (urdos_sw)applet_sw;
            }
        }
    }
    sw = (status == URDOS_OTA_POR_OK && card->ota.push_format != 0u) ? defer_push(card, p, answer, answer_len, resp)
                                                                     : deliver(card, p, status, answer, answer_len, resp);
    card->ota.push_format = 0u;
    urdos_wipe(answer, sizeof(card->ota_octets.answer));
    urdos_wipe(stored, sizeof(stored));
    return sw;
}

static urdos_sw take_packet(urdos_card *card, packet *p, const uint8_t *cmd, uint16_t i, urdos_response *resp);

/* The concatenation element of an SM (TS 23.040 v19 clauses 9.2.3.24.1 and 9.2.3.24.8). */
typedef struct {
    bool present;
    bool wide;
    uint16_t ref;
    uint8_t max;
    uint8_t seq;
} segment;

/* The slot of a concatenated message emptied, its octets wiped (choices 220, 223). */
static void drop_message(urdos_card *card)
{
    urdos_ota *ota = &card->ota;

    urdos_wipe(card->ota_octets.segments, sizeof(card->ota_octets.segments));
    urdos_wipe(card->ota_octets.lengths, sizeof(card->ota_octets.lengths));
    urdos_wipe(card->ota_octets.cb_list, sizeof(card->ota_octets.cb_list));
    ota->cat_max = 0u;
    ota->cat_mask = 0u;
    ota->cat_dirty = false;
}

/*
 * TS 31.130 v19.2.0 clause 6.2: whether an unformatted concatenated message of this bearer is linked for the
 * applets: an SMS-PP download or a short message stored in EF SMS of uncompressed 8-bit or UCS2 data ("The
 * minimum requirement"), Cell Broadcast pages; each while an applet is registered to its unformatted event (else
 * its segments are dropped). USSD Messages are concatenated by TS 31.115's CCF, a formatted message's only.
 */
static bool linkable(urdos_card *card, const packet *p)
{
    switch (bearer_of(p)) {
    case BEARER_SMS_PP:
        return class_2_linkable(p->dcs) && urdos_usat_registered(card, URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_ENV);
    case BEARER_SMS_UPD:
        return class_2_linkable(p->dcs) && urdos_usat_registered(card, URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_UPD);
    case BEARER_CB:
        return urdos_usat_registered(card, URDOS_USAT_EVENT_UNFORMATTED_SMS_CB);
    default:
        return false;
    }
}

/*
 * TS 31.130 v19.2.0 clause 6.2: an unformatted message linked whole, to every applet registered to its event. A short
 * message: "placed in one SMS TPDU TLV (with TP-UDL field coded on one octet) ... The concatenation control headers
 * ... shall not be present in the SMS TPDU. The TP-elements of the SMS TPDU and the Address ... shall correspond to
 * the ones in the last received Short Message": the last SM's first octet with TP-UDHI clear (the slot keeps no
 * element of the headers but their data), its TP-OA, TP-PID, TP-DCS and TP-SCTS, TP-UDL 'FF' past 255. Stored in EF
 * SMS: Device Identities of the last record, its RP-OA, the AID of an ADF (EVENT_UNFORMATTED_SMS_PP_UPD). Cell
 * Broadcast: "one Cell Broadcast page TLV", the last page's header then the pages' contents in order. An SMS-PP
 * download's applets answer in the ENVELOPE's response (the EnvelopeResponseHandler of Table 2); the others have none.
 */
static urdos_sw link_whole(urdos_card *card, const packet *p, const uint8_t *whole, uint16_t total, urdos_response *resp)
{
    uint8_t *list = card->ota_octets.input;
    uint32_t at = 0u;
    uint32_t object = p->cb ? (uint32_t)p->head_len + total : 1u + p->origin_len + 2u + 7u + 1u + total;
    uint16_t out_len = 0u;
    uint16_t sw;
    int16_t event = p->cb ? URDOS_USAT_EVENT_UNFORMATTED_SMS_CB
                          : (p->upd ? URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_UPD : URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_ENV);

    if (p->origin_len > sizeof(p->origin) || p->sc_len > sizeof(p->sc) || p->aid_len > 16u ||
        4u + 2u + p->sc_len + 4u + object + 2u + p->aid_len > sizeof(card->ota_octets.input)) {
        return URDOS_SW_OK;
    }
    list[at++] = 0x82u;
    list[at++] = 0x02u;
    list[at++] = p->upd ? p->record : 0x83u;
    list[at++] = p->upd ? p->record_status : 0x81u;
    if (!p->cb && p->sc_len != 0u) {
        list[at++] = 0x86u;
        list[at++] = p->sc_len;
        memcpy(&list[at], p->sc, p->sc_len);
        at += p->sc_len;
    }
    list[at++] = p->cb ? 0x8Cu : 0x8Bu;
    put_length(list, &at, object);
    if (p->cb) {
        memcpy(&list[at], p->head, p->head_len);
        at += p->head_len;
    } else {
        list[at++] = (uint8_t)(p->first & (uint8_t)~0x40u);
        memcpy(&list[at], p->origin, p->origin_len);
        at += p->origin_len;
        list[at++] = p->tp_pid;
        list[at++] = p->tp_dcs;
        memcpy(&list[at], p->scts, 7u);
        at += 7u;
        list[at++] = (uint8_t)(total > 0xFFu ? 0xFFu : total);
    }
    memcpy(&list[at], whole, total);
    at += total;
    if (p->upd && p->aid_len != 0u) {
        list[at++] = 0xAFu;
        list[at++] = p->aid_len;
        memcpy(&list[at], p->aid, p->aid_len);
        at += p->aid_len;
    }
    sw = urdos_usat_raise_linked(card, event, p->cb ? 0xD2u : 0xD1u, list, (uint16_t)at, resp->buf,
                                 (p->cb || p->upd) ? 0u : URDOS_RESPONSE_MAX, &out_len);
    resp->len = (p->cb || p->upd) ? 0u : out_len;
    urdos_wipe(list, at);
    return (urdos_sw)sw;
}

/*
 * Row A237: an unformatted Cell Broadcast message whose pages are all in cb_list (take_segment), linked in place: the head
 * of the list written right before the first page, so that one Cell Broadcast page TLV holds the last page's header and the
 * pages in order (TS 31.130 v19.2.0 clause 6.2), then raised as link_whole raises it. The pages stay until the command has
 * held (urdos_ota_held), as a slot's segments do.
 */
static urdos_sw link_cb_in_place(urdos_card *card, const packet *p, uint8_t pages, urdos_response *resp)
{
    uint8_t *place = card->ota_octets.cb_list;
    uint32_t object = (uint32_t)p->head_len + (uint32_t)pages * URDOS_OTA_CB_USER;
    /* Two pages at least: 6 + 164 octets, a length of two octets ('81') or three ('82'). */
    uint32_t length_len = (object > 0xFFu) ? 3u : 2u;
    uint32_t start = URDOS_OTA_CB_LIST_HEAD - (4u + 1u + length_len + p->head_len);
    uint32_t at = start;
    uint16_t out_len = 0u;
    uint16_t sw;

    place[at++] = 0x82u;
    place[at++] = 0x02u;
    place[at++] = 0x83u;
    place[at++] = 0x81u;
    place[at++] = 0x8Cu;
    put_length(place, &at, object);
    memcpy(&place[at], p->head, p->head_len);
    sw = urdos_usat_raise_linked(card, URDOS_USAT_EVENT_UNFORMATTED_SMS_CB, 0xD2u, &place[start],
                                 (uint16_t)(URDOS_OTA_CB_LIST_HEAD - start + (uint32_t)pages * URDOS_OTA_CB_USER), resp->buf, 0u, &out_len);
    resp->len = 0u;
    return (urdos_sw)sw;
}

/*
 * One segment of a concatenated Command Packet (TS 31.115 v19 clause 4.3; choices 218 to 220): kept at the place of its
 * sequence number; the ENVELOPE that brings the last missing one has the whole packet processed, every other one is
 * answered '90 00' with no data.
 */
static urdos_sw take_segment(urdos_card *card, packet *p, const segment *cat, bool command, const uint8_t *data, uint16_t data_len,
                             urdos_response *resp)
{
    urdos_ota *ota = &card->ota;
    urdos_ota_octets *octets = &card->ota_octets;
    uint16_t bit;
    uint16_t full;
    uint16_t total = 0u;
    unsigned n;
    urdos_sw sw;
    /* Row A237: the pages of an unformatted Cell Broadcast message go to cb_list, up to URDOS_OTA_CB_PAGES_MAX of them. */
    bool cb_place = p->cb && !command;

    /*
     * More segments than the card holds: not taken, and the slot as it was. The status "Insufficient
     * memory to process incoming message" ('07', TS 102 225 v19 Table 5) is the card's; no Response
     * Packet carries it: the sender is not authenticated before the whole packet is there, and over
     * SMS-PP such a sender gets nothing (TS 31.115 v19 clause 4.2). A port shows it (last_status).
     */
    /* A USSD Message of up to URDOS_OTA_SLOT_PLACE octets (TS 31.115 v19 Annex A), an SM's TP-UD of 134. */
    if (cat->max > (cb_place ? URDOS_OTA_CB_PAGES_MAX : URDOS_OTA_SEGMENTS_MAX) ||
        data_len > (p->ussd ? URDOS_OTA_SLOT_PLACE : URDOS_OTA_SEGMENT_MAX)) {
        card->ota.last_status = URDOS_OTA_INSUFFICIENT_MEMORY;
        return URDOS_SW_OK;
    }
    /* Another message (reference, its form, maximum, TP-OA or, bearer): the one in the slot is dropped. */
    if (ota->cat_max == 0u || ota->cat_wide != cat->wide || ota->cat_ref != cat->ref || ota->cat_max != cat->max
        || ota->cat_origin_len != p->origin_len || memcmp(ota->cat_origin, p->origin, p->origin_len) != 0 || ota->cat_bearer != bearer_of(p)) {
        drop_message(card);
        ota->cat_generation++;
        ota->cat_wide = cat->wide;
        ota->cat_ref = cat->ref;
        ota->cat_max = cat->max;
        ota->cat_origin_len = p->origin_len;
        memcpy(ota->cat_origin, p->origin, p->origin_len);
        ota->cat_bearer = bearer_of(p);
    }
    /*
     * The first segment carries the CPI and the Command Header; a first one without it drops the message. TS
     * 31.130 v19.2.0 clause 6.2: unless it is an unformatted message the (U)SAT Framework links for the applets
     * registered to its event ("it is the responsibility of the (U)SAT Framework to link single Short Messages
     * together", and so single Cell Broadcast pages): kept then, and given to them whole (link_whole).
     */
    if (cat->seq == 1u && !command && !linkable(card, p)) {
        drop_message(card);
        return URDOS_SW_OK;
    }
    bit = (uint16_t)(1u << (cat->seq - 1u));
    if ((ota->cat_mask & bit) != 0u) {
        /* A repeated segment is not taken a second time. */
        return URDOS_SW_OK;
    }
    if (cat->seq == 1u) {
        ota->cat_command = command;
    }
    /*
     * The segment that would complete a message for a receiver that is busy is not taken ('93 00'):
     * the slot keeps the others, and the network's retry of this one completes it (TS 31.111 v19.4
     * clause 7.1.1.1). The TAR is in the clear part of the first segment (TS 31.115 v19 Table 1).
     */
    if ((uint16_t)(ota->cat_mask | bit) == (uint16_t)((1u << cat->max) - 1u) && ota->cat_command) {
        const uint8_t *first = (cat->seq == 1u) ? data : octets->segments[0];
        uint16_t first_len = (cat->seq == 1u) ? data_len : octets->lengths[0];

        if (first_len >= 10u && urdos_lwm2m_busy_at(card, &first[7])) {
            return URDOS_SW_TOOLKIT_BUSY;
        }
    }
    if (cb_place) {
        memcpy(&octets->cb_list[URDOS_OTA_CB_LIST_HEAD + (uint32_t)(cat->seq - 1u) * URDOS_OTA_CB_USER], data, data_len);
    } else {
        memcpy(octets->segments[cat->seq - 1u], data, data_len);
        octets->lengths[cat->seq - 1u] = (uint8_t)data_len;
    }
    ota->cat_mask = (uint16_t)(ota->cat_mask | bit);
    ota->cat_dirty = true;
    if (cat->seq == 1u) {
        ota->cat_pid = p->pid;
        ota->cat_dcs = p->dcs;
        ota->cat_address_len = p->address_len;
        memcpy(ota->cat_address, p->address, p->address_len);
    }
    full = (uint16_t)((1u << cat->max) - 1u);
    if (ota->cat_mask != full) {
        return URDOS_SW_OK;
    }
    if (cb_place) {
        ota->cat_max = 0u;
        ota->cat_mask = 0u;
        sw = link_cb_in_place(card, p, cat->max, resp);
        if (sw == URDOS_SW_TOOLKIT_BUSY) {
            /* As a whole of the slot below: the retry of this page completes the message. */
            ota->cat_max = cat->max;
            ota->cat_mask = (uint16_t)(full & (uint16_t)~bit);
        }
        return sw;
    }
    /*
     * The whole packet, in order of the sequence numbers, into octets->packet; the slot empty, its
     * octets left until the command has held (urdos_ota_held), so that the same segment completes
     * it again after a commit that fails. A whole past URDOS_OTA_PACKET_MAX (USSD Messages of more
     * than 134 octets) is not taken, as a message of more segments than the slot holds.
     */
    for (n = 0u; n < cat->max; n++) {
        if ((uint32_t)total + octets->lengths[n] > URDOS_OTA_PACKET_MAX) {
            drop_message(card);
            card->ota.last_status = URDOS_OTA_INSUFFICIENT_MEMORY;
            return URDOS_SW_OK;
        }
        memcpy(&octets->packet[total], octets->segments[n], octets->lengths[n]);
        total = (uint16_t)(total + octets->lengths[n]);
    }
    ota->cat_max = 0u;
    ota->cat_mask = 0u;
    if (!ota->cat_command) {
        sw = link_whole(card, p, octets->packet, total, resp);
    } else {
        p->pid = ota->cat_pid;
        p->dcs = ota->cat_dcs;
        p->address_len = ota->cat_address_len;
        memcpy(p->address, ota->cat_address, ota->cat_address_len);
        sw = take_packet(card, p, octets->packet, total, resp);
    }
    urdos_wipe(octets->packet, total);
    if (sw == URDOS_SW_TOOLKIT_BUSY) {
        /*
         * A157: '93 00' to the last segment, the terminal's retry is that segment alone (TS 31.111 v19.4 clause
         * 7.1.1.1, "the ME shall either retry the command"): the others stay in the slot, as with the busy check above.
         */
        ota->cat_max = cat->max;
        ota->cat_mask = (uint16_t)(full & (uint16_t)~bit);
    }
    return sw;
}

/*
 * One whole Command Packet, from CPL on (TS 31.115 v19 Table 1), from a single SM or a concatenated
 * message: its header, its receiver, its security, then act(). Its secured data is wiped on every way out.
 */
static urdos_sw take_packet(urdos_card *card, packet *p, const uint8_t *cmd, uint16_t i, urdos_response *resp)
{
    urdos_ota_octets *octets = &card->ota_octets;
    uint16_t cpl;
    uint8_t chl;
    uint8_t sum_len;
    uint16_t secured_len;
    urdos_rfm_receiver store;
    applet_receiver applet;
    const urdos_ota_receiver *const *r;
    const urdos_ota_range_receiver *const *range;
    bool level;
    bool indexes;
    bool any;
    bool wide = false;
    urdos_sw sw = URDOS_SW_OK;

    /*
     * CPL in two octets, CHL in one (TS 31.115 v19 Table 1). A header that does not read is discarded, with no
     * further action (TS 102 225 v19 clause 4.1 rule 5); so is one of a reserved coding.
     */
    if (i < 3u + HEADER_FIXED) {
        return URDOS_SW_OK;
    }
    cpl = (uint16_t)((cmd[0] << 8) | cmd[1]);
    chl = cmd[2];
    if (cpl + 2u > i || chl < HEADER_FIXED || chl + 1u > cpl) {
        return URDOS_SW_OK;
    }
    p->spi1 = cmd[3];
    p->spi2 = cmd[4];
    p->kic = cmd[5];
    p->kid = cmd[6];
    memcpy(p->tar, &cmd[7], 3u);
    sum_len = (uint8_t)(chl - HEADER_FIXED);
    secured_len = (uint16_t)(cpl - 1u - chl);
    if (SPI1_CHECKSUM(p->spi1) == CHECKSUM_DS || SPI2_POR(p->spi2) == POR_RESERVED || SPI2_CHECKSUM(p->spi2) == CHECKSUM_DS) {
        return URDOS_SW_OK;
    }
    /*
     * The rules for the security of a response (clause 5.1.1): a checksum as the command's, ciphering only after a
     * CC and ciphering. A violation is handled as an error whose sender cannot be authenticated: over SMS-PP, nothing.
     */
    if ((SPI2_CHECKSUM(p->spi2) != CHECKSUM_NONE && SPI2_CHECKSUM(p->spi2) != SPI1_CHECKSUM(p->spi1))
        || (SPI2_CIPHER(p->spi2) && (!SPI1_CIPHER(p->spi1) || SPI1_CHECKSUM(p->spi1) != CHECKSUM_CC))) {
        return URDOS_SW_OK;
    }
    /* Over SMS-PP a Proof of Receipt only to a sender a CC authenticates, and else no processing (TS 31.115 v19 clause 4.2). */
    if (!p->cb && SPI2_POR(p->spi2) != POR_NONE && SPI1_CHECKSUM(p->spi1) != CHECKSUM_CC) {
        return URDOS_SW_OK;
    }
    memcpy(card->ota.packet_tar, p->tar, 3u);
    for (r = urdos_ota_receivers; *r != NULL && memcmp((*r)->tar, p->tar, 3u) != 0; r++) {
    }
    /* A235: a message stored in EF SMS is for the toolkit applet of its TAR alone (TS 31.130 v19.2.0 clause 6.2). */
    any = !p->upd;
    p->receiver = any ? *r : NULL;
    p->range = NULL;
    /* Then a receiver of a TAR range (TS 31.114 v8.0.0 clause 5.3.1). */
    for (range = urdos_ota_range_receivers; any && p->receiver == NULL && *range != NULL; range++) {
        if ((*range)->claims != NULL && (*range)->claims(*range, card, p->tar)) {
            p->range = *range;
            p->receiver = &(*range)->base;
        }
    }
    /*
     * The ISD-R at its TAR '00 00 01' (SGP.02 v4.2 Annex H) when the image gave it key sets
     * (core/src/sd_isdr.c), before any of the profile's: a profile's application never stands in for the ISD-R.
     */
    if (any && p->receiver == NULL && urdos_sd_isdr_receiver_find(card, p->tar, &store)) {
        p->receiver = &store.base;
    }
    /* The build's list first, then an RFM instance of the profile by its TAR. */
    if (any && p->receiver == NULL && urdos_card_has_files(card) && urdos_rfm_receiver_find(card->fs, p->tar, &store)) {
        p->receiver = &store.base;
    }
    /* The LwM2M UICC Application at 'B2 02 03', before the domain the profile has there (core/src/lwm2m.c). */
    if (any && p->receiver == NULL && urdos_card_has_files(card) && urdos_lwm2m_receiver_find(card, p->tar, &store)) {
        p->receiver = &store.base;
    }
    /* The Smartcard Web Server at 'B2 01 01', before the domain the profile has there. */
    if (any && p->receiver == NULL && urdos_card_has_files(card) && scws_receiver_find(card, p->tar, &store)) {
        p->receiver = &store.base;
    }
    /* A toolkit applet registered with the TAR, before the domains. */
    if (p->receiver == NULL && urdos_card_has_files(card) && applet_receiver_find(card, p, cmd, sum_len, &applet)) {
        p->receiver = &applet.store.base;
    }
    /* Then the profile's MNO-SD at the Issuer Security Domain's TARs. */
    if (any && p->receiver == NULL && urdos_card_has_files(card) && urdos_rfm_domain_receiver_find(card->fs, p->tar, &store)) {
        p->receiver = &store.base;
    }
    /* No receiver, no key to authenticate the sender with: TAR unknown is never answered over SMS-PP. */
    if (p->receiver == NULL) {
        return URDOS_SW_OK;
    }
    /*
     * The algorithms (clauses 5.1.2 and 5.1.3): a key in use names AES and a key version of 1 to 15 (Table A.1: '00' is
     * reserved), AES goes with a counter set to '10' or '11' (clauses 5.1.2 and 5.1.3.1), a redundancy check names a CRC.
     * A KIc or a KID the packet does not use is read for its key version only: two that differ, neither '0', are
     * rejected with "Unidentified security error" (Annex A.2), the code of a Command Header the card cannot interpret
     * whose response goes out with no security (Table 5), the response of rule 4, which SMS-PP does not send.
     */
    /* A receiver of key indexes takes any two, '0' included (TS 31.114 v8.0.0 clauses 5.3.1.1.4 and 5.3.1.1.5). */
    indexes = p->range != NULL && p->range->key_indexes;
    if ((!indexes && (p->kic >> 4) != 0u && (p->kid >> 4) != 0u && (p->kic >> 4) != (p->kid >> 4))
        || (SPI1_CIPHER(p->spi1) && (!algorithm_named(p->kic) || (!indexes && (p->kic >> 4) == 0u)))
        || (SPI1_CHECKSUM(p->spi1) == CHECKSUM_CC && (!algorithm_named(p->kid) || (!indexes && (p->kid >> 4) == 0u)))
        || ((SPI1_CIPHER(p->spi1) || SPI1_CHECKSUM(p->spi1) == CHECKSUM_CC) && SPI1_COUNTER(p->spi1) < COUNTER_HIGHER)
        || (SPI1_CHECKSUM(p->spi1) == CHECKSUM_RC && !crc_named(p->kid, &wide))) {
        return URDOS_SW_OK;
    }
    /*
     * The receiver's own admission (TS 31.114 v8.0.0 clauses 5.3.1.1.7 and 5.3.1.2), before any key is taken: a packet
     * it refuses is discarded as one whose TAR is unknown, unanswered, its counter untouched.
     */
    if (p->range != NULL && p->range->admit != NULL && !p->range->admit(p->range, card, p->spi1, p->kic, p->kid)) {
        return URDOS_SW_OK;
    }
    /* The minimum security level is checked before the security of the packet is processed (TS 102 226 v19 clause 6.1). */
    level = level_sufficient(p->receiver, p->spi1);
    if (take_keys(card, p) && sum_len == checksum_length(p, SPI1_CHECKSUM(p->spi1))
        && open_packet(p, cmd, sum_len, secured_len, octets->secured, octets->input)) {
        sw = act(card, p, level, sum_len, secured_len, octets->secured, resp);
    }
    urdos_wipe(octets->secured, sizeof(octets->secured));
    urdos_wipe(&p->keys, sizeof(p->keys));
    return sw;
}

/*
 * A Response Packet the card receives (TS 31.115 v19 clause 4.4): its TAR after '02 71 00', RPL and RHL; the range receiver that
 * claims it and takes Response Packets. Nothing goes back for it.
 */
static void reverse_por(urdos_card *card, const uint8_t *ud, uint16_t len)
{
    unsigned i;

    if (len < 9u || ud[0] != 2u) {
        return;
    }
    for (i = 0u; urdos_ota_range_receivers[i] != NULL; i++) {
        const urdos_ota_range_receiver *r = urdos_ota_range_receivers[i];

        if (r->claims(r, card, &ud[6]) && r->por != NULL) {
            r->por(r, card, ud, len);
            return;
        }
    }
}

bool urdos_ota_check_response(urdos_card *card, const urdos_ota_outgoing *o, const uint8_t *ud, uint16_t len, uint8_t *status,
                              uint16_t *data_len)
{
    uint8_t *input = card->ota_octets.input;
    packet p;
    uint8_t kind = SPI2_CHECKSUM(o->spi2);
    uint8_t sum_len;
    uint8_t sum[16];
    uint16_t rpl;
    uint16_t pad;
    uint16_t data_at;
    bool wide = false;
    bool ok;

    memset(&p, 0, sizeof(p));
    p.kid = o->kid;
    p.keys = o->keys;
    sum_len = checksum_length(&p, kind);
    /* '02 71 00', RPL of two octets, RHL of one, TAR, CNTR, PCNTR, status (TS 31.115 v19 Table 3, TS 102 225 v19 Table 3). */
    if (len < 16u || len > URDOS_OTA_PACKET_MAX || ud[0] != 0x02u || ud[1] != IEI_RESPONSE || ud[2] != 0x00u || kind == CHECKSUM_DS
        || (kind == CHECKSUM_CC && (!key_named(o->kid, o->keys.kid_tdea, o->keys.kid, o->keys.kid_len) || sum_len == 0u))
        || (kind == CHECKSUM_RC && !crc_named(o->kid, &wide))) {
        urdos_wipe(&p, sizeof(p));
        return false;
    }
    rpl = (uint16_t)((ud[3] << 8) | ud[4]);
    if ((uint32_t)rpl + 5u != len || ud[5] != 10u + sum_len || len < 16u + sum_len) {
        urdos_wipe(&p, sizeof(p));
        return false;
    }
    memcpy(input, ud, len);
    /* "If ciphering is indicated, first the RC/CC/DS shall be calculated ..., and then ciphering shall be applied": CNTR on. */
    if (SPI2_CIPHER(o->spi2)) {
        if ((len - 9u) % cipher_block(&o->keys) != 0u || !key_named(o->kic, o->keys.kic_tdea, o->keys.kic, o->keys.kic_len)
            || !kic_cbc(&o->keys, true, &input[9], (size_t)(len - 9u))) {
            urdos_wipe(input, len);
            urdos_wipe(&p, sizeof(p));
            return false;
        }
    }
    pad = input[14];
    data_at = (uint16_t)(16u + sum_len);
    /* The TAR and the counter "shall be a copy" of the command's; padding only when ciphered, within the data. */
    ok = memcmp(&input[6], o->tar, 3u) == 0 && memcmp(&input[9], o->counter, URDOS_OTA_COUNTER) == 0 && (uint32_t)data_at + pad <= len
         && (pad == 0u || SPI2_CIPHER(o->spi2));
    if (ok && sum_len > 0u) {
        uint16_t n = (uint16_t)(len - data_at);
        uint8_t got[16];

        /* UDHL, IEIa, IEIDLa, RPL and RHL in the calculation (TS 31.115 v19 clause 4.4), then TAR to the status, the data. */
        memcpy(got, &input[16], sum_len);
        memmove(&input[16], &input[data_at], n);
        ok = checksum(&p, kind, input, (uint16_t)(16u + n), sum, sum_len) && memcmp(got, sum, sum_len) == 0;
        urdos_wipe(got, sizeof(got));
    }
    if (ok) {
        *status = input[15];
        *data_len = (uint16_t)(len - data_at - pad);
    }
    urdos_wipe(input, len);
    urdos_wipe(sum, sizeof(sum));
    urdos_wipe(&p, sizeof(p));
    return ok;
}

/*
 * The user data header (TS 23.040 v19 clause 9.2.3.24): elements in any order; of '00' and '08', not
 * repeatable and of one meaning, the last that occurs (page 75); one of another length is a reserved value,
 * ignored; false for a header whose last element runs short or long, which is ignored whole. IEI '70' or '71'
 * with nothing in its data is the CPI or the RPI. (The loop of urdos_ota_sms_pp, for urdos_ota_sms_upd too.)
 */
static bool read_header(const uint8_t *ud, bool *command, bool *response, segment *cat)
{
    uint16_t udhl = ud[0];
    uint16_t i;

    for (i = 1u; i + 1u < 1u + udhl; i = (uint16_t)(i + 2u + ud[i + 1u])) {
        *command = *command || (ud[i] == IEI_COMMAND && ud[i + 1u] == 0u);
        *response = *response || (ud[i] == IEI_RESPONSE && ud[i + 1u] == 0u);
        if (ud[i] == IEI_CONCATENATED_8 && ud[i + 1u] == 3u && i + 5u <= 1u + udhl) {
            cat->present = true;
            cat->wide = false;
            cat->ref = ud[i + 2u];
            cat->max = ud[i + 3u];
            cat->seq = ud[i + 4u];
        } else if (ud[i] == IEI_CONCATENATED_16 && ud[i + 1u] == 4u && i + 6u <= 1u + udhl) {
            cat->present = true;
            cat->wide = true;
            cat->ref = (uint16_t)((ud[i + 2u] << 8) | ud[i + 3u]);
            cat->max = ud[i + 4u];
            cat->seq = ud[i + 5u];
        }
    }
    return i == 1u + udhl;
}

urdos_sw urdos_ota_sms_pp(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp)
{
    packet p;
    urdos_ctlv item;
    uint16_t at = 0u;
    const uint8_t *tpdu = NULL;
    uint16_t tpdu_len = 0u;
    const uint8_t *ud = NULL;
    uint16_t ud_len = 0u;
    uint16_t udhl;
    bool command = false;
    bool response = false;
    segment cat;

    card->ota.last_status = 0xFFu;
    /*
     * One packet's Proof of Receipt and actions wait for the slot: "SIM Application Toolkit Busy" until they have gone
     * (clause 7.1.1.1).
     */
    if (card->ota.submit_owed || card->ota.owed_head < card->ota.owed_count) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    memset(&p, 0, sizeof(p));
    memset(&cat, 0, sizeof(cat));
    /* The objects of clause 7.1.1.2 this card reads: the Address and the SMS TPDU. */
    while (urdos_ctlv_next(value, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == 0x06u && p.address_len == 0u && item.len <= sizeof(p.address)) {
            memcpy(p.address, item.value, item.len);
            p.address_len = (uint8_t)item.len;
        } else if (!item.three_byte && item.tag == 0x0Bu && tpdu == NULL) {
            tpdu = item.value;
            tpdu_len = item.len;
        }
    }
    /*
     * Not a data download of the (U)SIM, user data longer than one SM of 8-bit data can hold (TS 23.038 v19 clause 4),
     * or no command packet in it: nothing for the card to act on.
     */
    /* UCS2 too, for an unformatted concatenated message the applets are given linked (link_whole); no packet in it. */
    if (tpdu == NULL || !read_deliver(&p, tpdu, tpdu_len, &ud, &ud_len) || p.pid != PID_DATA_DOWNLOAD || !class_2_linkable(p.dcs)
        || ud_len < 1u || ud_len > URDOS_OTA_SM_MAX || 1u + ud[0] > ud_len) {
        return URDOS_SW_OK;
    }
    memcpy(p.sc, p.address, p.address_len);
    p.sc_len = p.address_len;
    /* The user data header (read_header). */
    udhl = ud[0];
    if (!read_header(ud, &command, &response, &cat)) {
        return URDOS_SW_OK;
    }
    /* A Command Packet comes in 8-bit data (TS 31.115 v19 clause 4.2); a UCS2 message is an unformatted one. */
    command = command && class_2_data(p.dcs);
    response = response && class_2_data(p.dcs);
    /* A maximum of 0, a sequence number of 0 or above the maximum: the receiver ignores the whole element. */
    if (cat.present && (cat.max == 0u || cat.seq == 0u || cat.seq > cat.max)) {
        cat.present = false;
    }
    /* Not concatenated, or a message of one segment: a single SM. */
    if (!cat.present || cat.max == 1u) {
        if (response && !command) {
            /* A Response Packet for a Command Packet of the card (in a single SM only), to the receiver of its TAR. */
            reverse_por(card, ud, ud_len);
            return URDOS_SW_OK;
        }
        if (!command) {
            return URDOS_SW_OK;
        }
        return take_packet(card, &p, &ud[1u + udhl], (uint16_t)(ud_len - 1u - udhl), resp);
    }
    return take_segment(card, &p, &cat, command, &ud[1u + udhl], (uint16_t)(ud_len - 1u - udhl), resp);
}

bool urdos_ota_sms_upd(urdos_card *card, uint8_t record, uint8_t status, const uint8_t *rp_oa, uint8_t rp_oa_len, const uint8_t *tpdu,
                       uint16_t tpdu_len, const uint8_t *aid, uint8_t aid_len)
{
    packet p;
    segment cat;
    const uint8_t *ud = NULL;
    uint16_t ud_len = 0u;
    uint16_t udhl;
    bool command = false;
    bool response = false;
    uint8_t none[1];
    urdos_response r;

    /* A packet's actions or Proof of Receipt wait: act() starts a new list, so the stored message waits for a later turn. */
    if (card->ota.submit_owed || card->ota.owed_head < card->ota.owed_count) {
        return false;
    }
    card->ota.last_status = 0xFFu;
    memset(&p, 0, sizeof(p));
    memset(&cat, 0, sizeof(cat));
    p.upd = true;
    p.record = record;
    p.record_status = status;
    p.aid = aid;
    p.aid_len = aid_len;
    /* The same SMS-DELIVER as an SMS-PP download's (TS 31.111 v19.4 clause 7.1.1.1: one the ME stores when the service is not there). */
    if (rp_oa_len > sizeof(p.sc) || aid_len > 16u || !read_deliver(&p, tpdu, tpdu_len, &ud, &ud_len) || p.pid != PID_DATA_DOWNLOAD ||
        !class_2_linkable(p.dcs) || ud_len < 1u || ud_len > URDOS_OTA_SM_MAX || 1u + ud[0] > ud_len || !read_header(ud, &command, &response, &cat)) {
        return true;
    }
    memcpy(p.sc, rp_oa, rp_oa_len);
    p.sc_len = rp_oa_len;
    memcpy(p.address, rp_oa, rp_oa_len);
    p.address_len = rp_oa_len;
    command = command && class_2_data(p.dcs);
    udhl = ud[0];
    /* No response goes anywhere (deliver()); what is written into it is nothing. */
    r.buf = none;
    r.len = 0u;
    if (cat.present && (cat.max == 0u || cat.seq == 0u || cat.seq > cat.max)) {
        cat.present = false;
    }
    if (!cat.present || cat.max == 1u) {
        if (command) {
            (void)take_packet(card, &p, &ud[1u + udhl], (uint16_t)(ud_len - 1u - udhl), &r);
        }
        return true;
    }
    (void)take_segment(card, &p, &cat, command, &ud[1u + udhl], (uint16_t)(ud_len - 1u - udhl), &r);
    return true;
}

/*
 * ENVELOPE (USSD DATA DOWNLOAD), TS 31.111 v19.4 clause 7.6.2 (the ENVELOPE routing brings 'D9' here): the
 * Device identities and the USSD string ('0A', TS 102 223 v18.3 clause 8.17: its DCS, then the string). A
 * string of DCS '96' whose PFI says "Application Data formatted according to the present document" (TS
 * 31.115 v19 Annex A) holds a Command Packet after the CPI '03' (clause 6.1), taken as one over SMS-PP is;
 * the response is the UICC response of at most 182 octets. Concatenated USSD messages (the CCF, clause 6.2)
 * are taken (A210). The CCF (Annex A: the reference, the total, the sequence; a total of 0, or a sequence
 * of 0 or above the total: "the receiving entity shall ignore the whole USSD Message") places each UM in
 * the slot by its sequence number as an SM's segment is placed, "The Command Packet Header will only be
 * present in the first segment" (clause 6.2), and the string that completes the message has the whole
 * processed. Its Proof of Receipt still goes back in one USSD String in the UICC response (answer_cap): the
 * card makes no response that needs '0C' and a concatenated response by SEND USSD (clause 6.4).
 */
urdos_sw urdos_ota_ussd(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp)
{
    packet p;
    segment cat;
    uint16_t at = 0u;
    urdos_ctlv item;
    const uint8_t *string = NULL;
    uint16_t string_len = 0u;
    const uint8_t *um;
    uint16_t um_len;
    uint16_t head;
    bool command;

    card->ota.last_status = 0xFFu;
    resp->len = 0u;
    /* While a packet's actions or Proof of Receipt wait, "SIM Application Toolkit Busy" (as for SMS-PP). */
    if (card->ota.submit_owed || card->ota.owed_head < card->ota.owed_count) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    while (urdos_ctlv_next(value, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == TAG_USSD_STRING && string == NULL) {
            string = item.value;
            string_len = item.len;
        }
    }
    /* The DCS, the PFI, the CPI, then a Command Packet's CPL and CHL at least. */
    if (string == NULL || string_len < 4u || string[0] != DCS_USSD || (string[1] & PFI_FORMAT_MASK) != PFI_FORMATTED
        || (string[1] & 0xF8u) != 0u) {
        return URDOS_SW_OK;
    }
    memset(&p, 0, sizeof(p));
    p.ussd = true;
    /* What the applet of the TAR is given of the last string (TS 31.130 v19.2.0 clause 6.2): its DCS, PFI and CCF. */
    head = ((string[1] & PFI_CCF) != 0u) ? 5u : 2u;
    if (string_len < head + 1u) {
        return URDOS_SW_OK;
    }
    memcpy(p.head, string, head);
    p.head_len = (uint8_t)head;
    um = &string[head];
    um_len = (uint16_t)(string_len - head);
    if (head == 5u && string[3] != 1u) {
        memset(&cat, 0, sizeof(cat));
        cat.present = true;
        cat.ref = string[2];
        cat.max = string[3];
        cat.seq = string[4];
        if (cat.max == 0u || cat.seq == 0u || cat.seq > cat.max) {
            return URDOS_SW_OK;
        }
        command = cat.seq == 1u && um[0] == CPI_USSD;
        return take_segment(card, &p, &cat, command, command ? &um[1] : um, command ? (uint16_t)(um_len - 1u) : um_len, resp);
    }
    /* One USSD Message, with a CCF of one (sequence 1) or none. */
    if (um[0] != CPI_USSD || (head == 5u && string[4] != 1u)) {
        return URDOS_SW_OK;
    }
    return take_packet(card, &p, &um[1], (uint16_t)(um_len - 1u), resp);
}

/*
 * ENVELOPE (CELL BROADCAST DOWNLOAD), TS 31.111 v19.4 clause 7.1.2.2 (the ENVELOPE routing brings 'D2' here): the
 * Cell Broadcast page ('0C', TS 102 223 v18.3 clause 8.5) of 88 octets, its 6-octet header (TS 31.115 v19 clause 5.1;
 * TS 23.041 v19.4 clause 9.4.1.2: Serial Number, Message Identifier, DCS, Page Parameter) and 82 user octets. A
 * Message Identifier of '1080' to '109F' carries a Command Packet (TS 31.115 v19 clause 5.2: "CPI coded on 2 octets
 * is mapped to MID"), Table 1's from CPL on in the first page, the rest in the next ones, reassembled by the Serial
 * Number in the slot of a concatenated SMS (at most URDOS_OTA_SEGMENTS_MAX pages). "Response parameters/data: None".
 */
urdos_sw urdos_ota_cell_broadcast(urdos_card *card, const uint8_t *value, uint16_t len, urdos_response *resp)
{
    packet p;
    segment cat;
    uint16_t at = 0u;
    urdos_ctlv item;
    const uint8_t *page = NULL;
    uint16_t mid;
    uint8_t total;
    uint8_t number;
    urdos_sw sw;

    card->ota.last_status = 0xFFu;
    resp->len = 0u;
    if (card->ota.submit_owed || card->ota.owed_head < card->ota.owed_count) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    while (urdos_ctlv_next(value, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == TAG_CB_PAGE && page == NULL && item.len == CB_PAGE_SIZE) {
            page = item.value;
        }
    }
    if (page == NULL) {
        return URDOS_SW_OK;
    }
    mid = (uint16_t)(((unsigned)page[2] << 8) | page[3]);
    /* TS 23.041 v19.4 clause 9.4.1.2.4: bits 0-3 the total, 4-7 the page number; a 0 in either is a single page. */
    total = (uint8_t)(page[5] & 0x0Fu);
    number = (uint8_t)(page[5] >> 4);
    if (total == 0u || number == 0u) {
        total = 1u;
        number = 1u;
    }
    memset(&p, 0, sizeof(p));
    p.cb = true;
    /* The page's header, the last page's for the applets (TS 31.130 v19.2.0 clause 6.2, "independently of the Page Parameter"). */
    memcpy(p.head, page, CB_HEADER);
    p.head_len = CB_HEADER;
    if (mid < CB_MID_FIRST || mid > CB_MID_LAST) {
        /*
         * A237: an unformatted message of several pages (core/src/usim_toolkit.c sends its pages here), linked
         * by its Serial Number and Message Identifier for the applets of EVENT_UNFORMATTED_SMS_CB (TS 31.130
         * v19.2.0 clause 6.2: "link single pages together to re-assemble the original message"; TS 23.041 v19.4
         * clause 9.4.1.2.1: the pages of one message share both), in the slot (take_segment, link_whole).
         */
        if (total == 1u || number > total) {
            return URDOS_SW_OK;
        }
        memset(&cat, 0, sizeof(cat));
        cat.present = true;
        cat.wide = true;
        cat.ref = (uint16_t)(((unsigned)page[0] << 8) | page[1]);
        cat.max = total;
        cat.seq = number;
        p.origin[0] = page[2];
        p.origin[1] = page[3];
        p.origin_len = 2u;
        sw = take_segment(card, &p, &cat, false, &page[CB_HEADER], CB_PAGE_SIZE - CB_HEADER, resp);
        resp->len = 0u;
        return sw;
    }
    /* The Message Identifier as the origin of a message whose pages the slot keeps (the TP-OA of an SMS). */
    p.origin[0] = page[2];
    p.origin[1] = page[3];
    p.origin_len = 2u;
    if (total == 1u) {
        sw = take_packet(card, &p, &page[CB_HEADER], CB_PAGE_SIZE - CB_HEADER, resp);
    } else if (number > total) {
        return URDOS_SW_OK;
    } else {
        memset(&cat, 0, sizeof(cat));
        cat.present = true;
        cat.wide = true;
        cat.ref = (uint16_t)(((unsigned)page[0] << 8) | page[1]);
        cat.max = total;
        cat.seq = number;
        sw = take_segment(card, &p, &cat, true, &page[CB_HEADER], CB_PAGE_SIZE - CB_HEADER, resp);
    }
    resp->len = 0u;
    return sw;
}

/* A BER-TV length of TS 101 220 v19 at `at`: its value and its octets; false when it does not read. */
static bool ber_tv(const uint8_t *d, uint16_t len, uint16_t at, uint16_t *value, uint16_t *octets)
{
    if (at >= len) {
        return false;
    }
    if (d[at] < 0x80u) {
        *value = d[at];
        *octets = 1u;
        return true;
    }
    if (d[at] == 0x81u && (unsigned)(len - at) >= 2u && d[at + 1u] >= 0x80u) {
        *value = d[at + 1u];
        *octets = 2u;
        return true;
    }
    if (d[at] == 0x82u && (unsigned)(len - at) >= 3u && d[at + 1u] != 0u) {
        *value = (uint16_t)(((unsigned)d[at + 1u] << 8) | d[at + 2u]);
        *octets = 3u;
        return true;
    }
    return false;
}

/*
 * One Command Packet of TS 102 225 v19 clause 7 (TCP/IP), the generic form of Table 1: CPI '01', CPL and
 * CHL as BER-TV lengths (clause 5.1.0: "Unless indicated otherwise, the CPL and the CHL shall be coded
 * according to BER-TV"), CHI null, then SPI to the secured data as over SMS. Processed as an SMS-PP
 * packet is, the Response Packet of Table 3 with RPI '02' left in urdos_card.ota_octets.response, its
 * length in *out_len (0: none). Rule 4 of clause 4.1 takes its second option on this bearer too: a
 * sender the card cannot authenticate gets no Response Packet. The TCP channel (PUSH P2 '03', TS 102 226
 * v19 clause 9.2.3) hands each packet here. The length the packet took, 0 when it does not read.
 */
uint16_t urdos_ota_tcp(urdos_card *card, const uint8_t *data, uint16_t len, uint16_t *out_len)
{
    packet p;
    uint16_t cpl;
    uint16_t chl;
    uint16_t cpl_octets;
    uint16_t chl_octets;
    uint16_t used;
    urdos_response resp;
    uint8_t *flat = card->ota_octets.packet;

    *out_len = 0u;
    card->ota.last_status = 0xFFu;
    if (len < 3u || data[0] != CPI_GENERIC || !ber_tv(data, len, 1u, &cpl, &cpl_octets)) {
        return 0u;
    }
    used = (uint16_t)(1u + cpl_octets + cpl);
    if (used > len || !ber_tv(data, used, (uint16_t)(1u + cpl_octets), &chl, &chl_octets) || cpl < chl_octets + chl
        || cpl_octets + chl_octets > 6u || cpl - chl_octets + 3u > sizeof(card->ota_octets.packet) || chl > 0xFFu) {
        return 0u;
    }
    if (card->ota.submit_owed || card->ota.owed_head < card->ota.owed_count) {
        return 0u;
    }
    memset(&p, 0, sizeof(p));
    p.generic = true;
    p.prefix_len = (uint8_t)(1u + cpl_octets + chl_octets);
    memcpy(p.prefix, data, p.prefix_len);
    /*
     * The packet in the form take_packet reads (CPL of two octets, CHL of one, then SPI on), its CPL counting CHL's one
     * octet: what the checksum covers is the prefix as it came.
     */
    {
        uint16_t rest = (uint16_t)(cpl - chl_octets);

        flat[0] = (uint8_t)((rest + 1u) >> 8);
        flat[1] = (uint8_t)(rest + 1u);
        flat[2] = (uint8_t)chl;
        memcpy(&flat[3], &data[1u + cpl_octets + chl_octets], rest);
        resp.buf = card->ota_octets.response;
        resp.len = 0u;
        (void)take_packet(card, &p, flat, (uint16_t)(3u + rest), &resp);
        urdos_wipe(flat, (size_t)(3u + rest));
    }
    *out_len = resp.len;
    return used;
}

/*
 * A Command Packet that came whole over CAT_TP (TS 102 225 v19 clause 6: "The generic secured Command Packet and
 * secured Response Packet are contained in the CAT_TP Packet Data", CPI '01' and CHI null as over TCP/IP, and on a
 * link a PUSH opened "incoming packets on that CAT_TP link shall be forwarded by TAR addressing"): urdos_ota_tcp's
 * processing, its Response Packet copied out when it fits `cap`. True when the packet was taken whole.
 */
bool urdos_ota_ip_packet(urdos_card *card, const uint8_t *octets, uint16_t len, uint8_t *response, uint16_t cap,
                         uint16_t *response_len)
{
    uint16_t out_len = 0u;
    bool taken = len > 0u && urdos_ota_tcp(card, octets, len, &out_len) == len;

    *response_len = 0u;
    if (taken && out_len > 0u && out_len <= cap) {
        memcpy(response, card->ota_octets.response, out_len);
        *response_len = out_len;
    }
    return taken;
}

void urdos_ota_clear(urdos_card *card)
{
    /*
     * A card reset ends the Administration Session too (GP Amendment B v1.2 clause 3.6: a command session is closed when "A
     * Card Reset occurs") and the Script Chaining of TS 102 226 v19 clause 5.2.1.4 ('01': "delete chaining information upon
     * card reset"), which is RAM of urdos_ota.
     */
    urdos_scp81_clear(card);
    memset(&card->ota, 0, sizeof(card->ota));
    memset(card->owed, 0, sizeof(card->owed));
    /* The USAT Interpreter's octets are the port's; wiped with the rest, and still the card's after. */
    {
        urdos_ui_octets *ui = card->ota_octets.ui;

        urdos_wipe(&card->ota_octets, sizeof(card->ota_octets));
        card->ota_octets.ui = ui;
        if (ui != NULL) {
            urdos_wipe(ui, sizeof(*ui));
        }
    }
    card->ota.last_status = 0xFFu;
    card->ota.submit_at = URDOS_OTA_SUBMIT_LAST;
}

bool urdos_ota_owe_action(urdos_card *card, uint8_t type, uint8_t qualifier, uint8_t destination, const uint8_t *objects,
                          uint16_t len)
{
    urdos_ota *ota = &card->ota;
    urdos_ota_action *a;

    if (ota->owed_count >= URDOS_OTA_OWED_MAX || len > URDOS_OTA_ACTION_MAX) {
        return false;
    }
    a = &card->owed[ota->owed_count];
    a->type = type;
    a->qualifier = qualifier;
    a->destination = destination;
    a->len = (uint8_t)len;
    if (len > 0u) {
        memcpy(a->objects, objects, len);
    }
    ota->owed_count++;
    return true;
}

void urdos_ota_drop_owed(urdos_card *card, uint8_t index)
{
    urdos_ota *ota = &card->ota;

    if (index >= ota->owed_count || index < ota->owed_head) {
        return;
    }
    memmove(&card->owed[index], &card->owed[index + 1u], (size_t)(ota->owed_count - index - 1u) * sizeof(card->owed[0]));
    ota->owed_count--;
    memset(&card->owed[ota->owed_count], 0, sizeof(card->owed[0]));
    /* The Proof of Receipt's place among them moves with the actions before it. */
    if (ota->submit_at != URDOS_OTA_SUBMIT_LAST && ota->submit_at > index) {
        ota->submit_at--;
    }
}

void urdos_ota_restore(urdos_card *card, const urdos_ota *before)
{
    uint8_t ended = card->ota.cat_generation;

    card->ota = *before;
    if (card->ota.cat_generation != ended) {
        drop_message(card);
    }
    /*
     * A PoR the command left goes with it, and so do its octets. One owed before the command stays
     * whole: nothing writes the Response Packet while a PoR is owed (the '93 00' of urdos_ota_sms_pp).
     */
    if (!card->ota.submit_owed) {
        urdos_wipe(card->ota_octets.response, sizeof(card->ota_octets.response));
    }
    /* What the command wrote for the LwM2M UICC Application goes with it. */
    urdos_lwm2m_restored(card);
}

void urdos_ota_held(urdos_card *card)
{
    if (card->ota.cat_dirty && card->ota.cat_max == 0u) {
        drop_message(card);
    }
    /* The LwM2M request handed over, the STORE DATA blocks sent or dropped: their octets. */
    urdos_lwm2m_held(card);
}

void urdos_ota_owe_response_here(urdos_card *card)
{
    if (card->ota.submit_at == URDOS_OTA_SUBMIT_LAST) {
        card->ota.submit_at = card->ota.owed_count;
    }
}

/* A PoR that is done or dropped, and its octets. */
static void submit_done(urdos_card *card)
{
    card->ota.submit_owed = false;
    card->ota.submit_command = false;
    urdos_wipe(card->ota_octets.response, sizeof(card->ota_octets.response));
}

/*
 * The next SMS-SUBMIT of the PoR (TS 23.040 v19 clause 9.2.2.2): TP-MTI '01', TP-RD clear, TP-VPF '00' (no validity
 * period), TP-SRR clear, TP-UDHI set, TP-RP clear; TP-MR '00', which the terminal sets (clause 9.2.3.6) and TS 31.124
 * v18.7 codes so; the TP-DA, TP-PID and TP-DCS of the command. Its TP-UD the whole Response Packet in one SM, or the
 * part of a concatenated one with its UDH (TS 31.115 v19 clause 4.5; TS 23.040 v19 clause 9.2.3.24.1). Its length.
 */
static uint16_t submit_tpdu(const urdos_card *card, uint8_t *t)
{
    const urdos_ota *ota = &card->ota;
    const uint8_t *response = card->ota_octets.response;
    uint16_t n = 0u;
    uint16_t from;
    uint16_t take;
    uint8_t seq = (uint8_t)(ota->submit_next + 1u);

    t[n++] = ota->submit_command ? ota->submit_first : 0x41u;
    t[n++] = 0x00u;
    memcpy(&t[n], ota->submit_da, ota->submit_da_len);
    n = (uint16_t)(n + ota->submit_da_len);
    t[n++] = ota->submit_pid;
    t[n++] = ota->submit_dcs;
    if (ota->submit_command && ota->submit_has_vp) {
        t[n++] = ota->submit_vp;
    }
    if (ota->submit_segments == 1u) {
        t[n++] = (uint8_t)ota->submit_len;
        memcpy(&t[n], response, ota->submit_len);
        return (uint16_t)(n + ota->submit_len);
    }
    if (seq == 1u) {
        /* The RPI of a Response Packet, or the CPI of a Command Packet the card sends (TS 31.115 v19 clause 4.3). */
        const uint8_t rpi[2] = { ota->submit_command ? IEI_COMMAND : IEI_RESPONSE, 0x00u };

        from = 3u;
        take = URDOS_OTA_POR_FIRST;
        t[n++] = (uint8_t)(8u + take);
        t[n++] = 0x07u;
        t[n++] = IEI_CONCATENATED_8;
        t[n++] = 0x03u;
        t[n++] = ota->submit_ref;
        t[n++] = ota->submit_segments;
        t[n++] = seq;
        memcpy(&t[n], rpi, sizeof(rpi));
        n = (uint16_t)(n + sizeof(rpi));
    } else {
        from = (uint16_t)(3u + URDOS_OTA_POR_FIRST + (seq - 2u) * URDOS_OTA_POR_NEXT);
        take = (uint16_t)(ota->submit_len - from);
        if (take > URDOS_OTA_POR_NEXT) {
            take = URDOS_OTA_POR_NEXT;
        }
        t[n++] = (uint8_t)(6u + take);
        t[n++] = 0x05u;
        t[n++] = IEI_CONCATENATED_8;
        t[n++] = 0x03u;
        t[n++] = ota->submit_ref;
        t[n++] = ota->submit_segments;
        t[n++] = seq;
    }
    memcpy(&t[n], &response[from], take);
    return (uint16_t)(n + take);
}

static bool issue_submit(urdos_card *card)
{
    urdos_ota *ota = &card->ota;
    /* The checksum input is free once a packet is done: the TPDU is built there, not on the stack. */
    uint8_t *tpdu = card->ota_octets.input;
    uint8_t objects[4u + 2u + 12u + 3u + URDOS_OTA_SUBMIT_MAX];
    uint16_t at = 0u;
    uint16_t tpdu_len;
    bool issued;

    /* Byte 4 bit 2 of the profile: SEND SHORT MESSAGE with 3GPP-SMS-TPDU. A terminal that no longer offers it gets none. */
    if (!urdos_terminal_offers(card, 4u, 2u)) {
        submit_done(card);
        return false;
    }
    tpdu_len = submit_tpdu(card, tpdu);
    /*
     * A null Alpha identifier, so that the terminal says nothing of the message it sends (TS 102 223 v18.3 clause 6.4.10),
     * the Address of the Service Centre the command came through, and the SMS TPDU; their flags set as PROACTIVE
     * COMMAND: SEND SHORT MESSAGE 1.1.1 of TS 31.124 v18.7 has them.
     */
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | 0x05u, NULL, 0u)
        || (ota->address_len > 0u && !urdos_ctlv_put(objects, sizeof(objects), &at, CR | 0x06u, ota->address, ota->address_len))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, CR | 0x0Bu, tpdu, tpdu_len)) {
        urdos_wipe(tpdu, tpdu_len);
        urdos_wipe(objects, sizeof(objects));
        submit_done(card);
        return false;
    }
    issued = urdos_proactive_issue(card, 0x00u, SEND_SHORT_MESSAGE, 0x00u, URDOS_CAT_DEVICE_NETWORK, objects, at);
    urdos_wipe(tpdu, tpdu_len);
    urdos_wipe(objects, sizeof(objects));
    if (!issued) {
        return false;
    }
    /* The next SM goes when the slot is free again; the place among the actions holds until the last has gone. */
    ota->submit_next++;
    if (ota->submit_next >= ota->submit_segments) {
        submit_done(card);
    }
    return true;
}

/*
 * With the slot free (core/src/toolkit.c): the next of what a packet left, in its order: the actions
 * up to the place of the Proof of Receipt, the SMS-SUBMIT, the actions after it. An action the slot or
 * the terminal's profile refuses is dropped and the next one tried, so that one never holds the rest.
 */
bool urdos_ota_issue_owed(urdos_card *card)
{
    urdos_ota *ota = &card->ota;
    bool asked = false;

    /* A233: a PUSH's answer that came, and the PoR that waited for it. */
    push_answered(card);

    for (;;) {
        const urdos_ota_action *a;
        bool submit_now = ota->submit_owed
                          && ota->owed_head >= ((ota->submit_at == URDOS_OTA_SUBMIT_LAST) ? ota->owed_count : ota->submit_at);

        if (submit_now) {
            if (issue_submit(card)) {
                return true;
            }
            /* A PoR the profile no longer takes is dropped (and the actions after it go on); one the slot refused waits. */
            if (ota->submit_owed) {
                return false;
            }
            continue;
        }
        if (ota->owed_head >= ota->owed_count) {
            const urdos_ota_range_receiver *const *range;

            ota->owed_count = 0u;
            ota->owed_head = 0u;
            ota->submit_at = URDOS_OTA_SUBMIT_LAST;
            /* Nothing of a packet is owed: a range receiver's own message, once in this turn (urdos_ota_range_receiver.send). */
            for (range = urdos_ota_range_receivers; !asked && *range != NULL; range++) {
                if ((*range)->send != NULL && (*range)->send(*range, card) && ota->submit_owed) {
                    asked = true;
                }
            }
            if (asked && ota->submit_owed) {
                continue;
            }
            return false;
        }
        a = &card->owed[ota->owed_head];
        ota->owed_head++;
        if (urdos_rfm_action_offered(card, a->type, a->qualifier)
            && urdos_proactive_issue(card, 0x00u, a->type, a->qualifier, a->destination, a->objects, a->len)) {
            return true;
        }
    }
}

/*
 * A Command Packet the card sends (TS 102 225 v19 clause 5.1; TS 31.115 v19 clauses 4.2 and 4.3), into ota_octets.response
 * after the UDH '02 70 00': CPL and CHL, SPI, KIc, KID, TAR, CNTR, PCNTR, the RC or CC, the data and its padding; the
 * checksum over CPL, CHL, the header but the checksum and the data with its padding, as a received packet's (clause 4.2:
 * "the Length of the Command Packet and the Length of the Command Header shall be included"), then CNTR on ciphered (TS 102
 * 225 v19 Table 1 note 1). Its length with the UDH; 0 when it cannot be made.
 */
static uint16_t command_packet(urdos_card *card, const urdos_ota_outgoing *o, const uint8_t *data, uint16_t len)
{
    uint8_t *out = card->ota_octets.response;
    uint8_t *input = card->ota_octets.input;
    packet p;
    uint8_t kind = SPI1_CHECKSUM(o->spi1);
    uint8_t sum_len;
    uint8_t sum[16];
    uint16_t pad = 0u;
    uint16_t total;
    uint16_t cpl;
    bool wide = false;

    memset(&p, 0, sizeof(p));
    p.kid = o->kid;
    p.keys = o->keys;
    sum_len = checksum_length(&p, kind);
    /* The security the card makes is the security it takes: AES or triple DES, CRC, a counter with ciphering or a CC. */
    if (kind == CHECKSUM_DS || (kind == CHECKSUM_CC && (!key_named(o->kid, o->keys.kid_tdea, o->keys.kid, o->keys.kid_len) || sum_len == 0u))
        || (kind == CHECKSUM_RC && !crc_named(o->kid, &wide))
        || (SPI1_CIPHER(o->spi1) && !key_named(o->kic, o->keys.kic_tdea, o->keys.kic, o->keys.kic_len))
        || ((SPI1_CIPHER(o->spi1) || kind == CHECKSUM_CC) && SPI1_COUNTER(o->spi1) < COUNTER_HIGHER)) {
        urdos_wipe(&p, sizeof(p));
        return 0u;
    }
    if (SPI1_CIPHER(o->spi1)) {
        uint16_t ciphered = (uint16_t)(URDOS_OTA_COUNTER + 1u + sum_len + len);
        uint16_t block = cipher_block(&o->keys);

        pad = (uint16_t)((block - ciphered % block) % block);
    }
    total = (uint16_t)(3u + 2u + 1u + HEADER_FIXED + sum_len + len + pad);
    if (total > URDOS_OTA_RESPONSE_MAX) {
        urdos_wipe(&p, sizeof(p));
        return 0u;
    }
    /* CPL counts CHL and what follows it; CHL the header from SPI to the end of the checksum (TS 102 225 v19 Table 1). */
    cpl = (uint16_t)(1u + HEADER_FIXED + sum_len + len + pad);
    out[0] = 0x02u;
    out[1] = IEI_COMMAND;
    out[2] = 0x00u;
    out[3] = (uint8_t)(cpl >> 8);
    out[4] = (uint8_t)cpl;
    out[5] = (uint8_t)(HEADER_FIXED + sum_len);
    out[6] = o->spi1;
    out[7] = o->spi2;
    out[8] = o->kic;
    out[9] = o->kid;
    memcpy(&out[10], o->tar, 3u);
    memcpy(&out[13], o->counter, URDOS_OTA_COUNTER);
    out[18] = (uint8_t)pad;
    if (len > 0u) {
        memcpy(&out[19u + sum_len], data, len);
    }
    memset(&out[19u + sum_len + len], 0, pad);
    if (sum_len > 0u) {
        uint16_t n = (uint16_t)(len + pad);

        /* CPL, CHL and the header to PCNTR, then the data and its padding. */
        memcpy(input, &out[3], 16u);
        memcpy(&input[16], &out[19u + sum_len], n);
        if (!checksum(&p, kind, input, (uint16_t)(16u + n), sum, sum_len)) {
            urdos_wipe(input, (size_t)(16u + n));
            urdos_wipe(&p, sizeof(p));
            return 0u;
        }
        memcpy(&out[19], sum, sum_len);
        urdos_wipe(input, (size_t)(16u + n));
        urdos_wipe(sum, sizeof(sum));
    }
    if (SPI1_CIPHER(o->spi1) && !kic_cbc(&o->keys, false, &out[13], (size_t)(total - 13u))) {
        urdos_wipe(&p, sizeof(p));
        urdos_wipe(out, total);
        return 0u;
    }
    urdos_wipe(&p, sizeof(p));
    return total;
}

bool urdos_ota_send_packet(urdos_card *card, const urdos_ota_outgoing *o, const uint8_t *data, uint16_t len)
{
    urdos_ota *ota = &card->ota;
    uint16_t total;
    uint16_t segments = 1u;
    /* TS 23.040 v19 clause 9.2.3.3: TP-VPF in bits 4 and 3 (numbered from 0), '10' the relative format of one octet (9.2.3.12.1). */
    bool relative = (o->first & 0x18u) == 0x10u;

    if (ota->submit_owed || ota->owed_head < ota->owed_count || !urdos_terminal_offers(card, 4u, 2u) || o->da_len < 2u
        || o->da_len > sizeof(ota->submit_da) || o->address_len > sizeof(ota->address) || (len > 0u && data == NULL)) {
        return false;
    }
    total = command_packet(card, o, data, len);
    if (total == 0u) {
        return false;
    }
    /* One SM up to 140 octets with its UDH; above, 132 octets after the first SM's UDH and 134 after each next one's. */
    if (total > URDOS_OTA_SM_MAX) {
        segments = (uint16_t)(1u + (total - 3u - URDOS_OTA_POR_FIRST + URDOS_OTA_POR_NEXT - 1u) / URDOS_OTA_POR_NEXT);
    }
    if (segments > URDOS_OTA_POR_SEGMENTS_MAX) {
        urdos_wipe(card->ota_octets.response, total);
        return false;
    }
    ota->submit_len = total;
    ota->submit_segments = (uint8_t)segments;
    ota->submit_next = 0u;
    ota->submit_ref = o->counter[URDOS_OTA_COUNTER - 1u];
    memcpy(ota->submit_da, o->da, o->da_len);
    ota->submit_da_len = o->da_len;
    ota->submit_pid = o->pid;
    ota->submit_dcs = o->dcs;
    memcpy(ota->address, o->address, o->address_len);
    ota->address_len = o->address_len;
    /*
     * The first octet (TS 23.040 v19 clauses 9.2.3.1, 9.2.3.25, 9.2.3.3, 9.2.3.5, 9.2.3.23, 9.2.3.17: bits 1-0 TP-MTI, 2 TP-RD,
     * 4-3 TP-VPF, 5 TP-SRR, 6 TP-UDHI, 7 TP-RP): TP-MTI SMS-SUBMIT, TP-UDHI set (every packet has its UDH, TS 31.115 v19
     * clause 4.1); TP-RD, TP-SRR and TP-RP as configured; TP-VPF kept relative with its one octet, cleared otherwise.
     */
    ota->submit_first = (uint8_t)((o->first & 0xA4u) | 0x40u | 0x01u | (relative ? 0x10u : 0x00u));
    ota->submit_has_vp = relative;
    ota->submit_vp = o->vp;
    ota->submit_command = true;
    ota->submit_owed = true;
    return true;
}
