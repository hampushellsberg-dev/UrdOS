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
 * UrdOS tests: the ISD-R as the terminal meets it (urdos/isdr.h): its selection with the File Control Information,
 * STORE DATA's blocks, the gate by what the terminal declared, and a response longer than one GET RESPONSE takes.
 * The card is the profile of slot 0 of a platform on the store (a card that is a file system alone has no ISD-R).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/emergency.h"
#include "urdos/es10_info.h"
#include "urdos/ipae.h"
#include "urdos/isdr.h"
#include "urdos/package.h"
#include "urdos/platform.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define ECASD "A0000005591010FFFFFFFF8900000200"
/* TERMINAL CAPABILITY as the console sends it: '83' = '07' and '84' = '01'. */
#define DECLARE_BOTH "80AA000008A906830107840101"
#define DECLARE_IPAD "80AA000005A903840101"
#define DECLARE_LPAD "80AA000005A903830107"
/* GetEID with its tag list (SGP.22 v2.7 clause 5.7.20): 'BF3E' { '5C' '5A' }. */
#define GET_EID "BF3E035C015A"

/*
 * EUICCInfo2's uiccCapability (core/src/isdr.c capability_declared): with euiccinfo2_uicc_capability_bits the EAP
 * client (bit 13), the IoT Minimal Profile (31), the SSIM with EAP-AKA' (38), mbmsAuthen-usim (12) and
 * dfLinkSupport (20) are declared; with euiccinfo2_more_claims the GBA for the USIM and the ISIM (10, 11), EF eAKA
 * (30), SUCI NSWO (32) and the NID (33), and the members globalplatformVersion 2.4.0 ('87'), the claims of
 * urdos_isdr_rsp_capability in rspCapability ('88': testProfileSupport, deviceInfoExtensibilitySupport,
 * serviceSpecificDataSupport), treProperties isDiscrete ('8D') and in iotSpecificInfo ecallSupported ('81': the
 * Emergency Mechanism is built, core/src/emergency.c), fallbackSupported ('82') and fallbackAllowedUpdateSupported
 * ('83'); without either, the recorded download's value (tests/data/download/load.log). Both options are on by
 * default. The answer's length, Le and the inner length follow. IoTSpecificInfo (SGP.32 v1.3 clause 5.9.2) in its
 * module's order and AUTOMATIC TAGS: iotVersion [0] 'A0', ecallSupported [1] NULL '81 00', fallbackSupported [2]
 * '82 00', fallbackAllowedUpdateSupported [3] '83 00'; the octets are asn1tools' for that value
 * (tools/vectors/es10_info.py iot_card_32, tests/vectors/es10_info.inc).
 */
#if URDOS_EUICCINFO2_UICC_CAPABILITY_BITS && URDOS_EUICCINFO2_MORE_CLAIMS
#define INFO2_CAPABILITY "8506" "016BBC1B83C2"
#elif URDOS_EUICCINFO2_UICC_CAPABILITY_BITS
#define INFO2_CAPABILITY "8506" "016B8C1B8102"
#elif URDOS_EUICCINFO2_MORE_CLAIMS
#define INFO2_CAPABILITY "8506" "066BB01382C0"
#else
#define INFO2_CAPABILITY "8505" "076B801380"
#endif
#if URDOS_EUICCINFO2_MORE_CLAIMS
#define INFO2_GP "8703020400"
#define INFO2_RSP "8802021C"
#define INFO2_TRE "8D020780"
#define INFO2_IOT "B40D" "A005" "0403010300" "8100" "8200" "8300"
#else
#define INFO2_GP ""
#define INFO2_RSP "880100"
#define INFO2_TRE ""
#define INFO2_IOT "B407" "A005" "0403010300"
#endif
/* 0xA4 octets inside 'BF22' with neither option (one more for the capability's longer string, eighteen for E2's and E3's members); four more with 'BF22' and its length. */
#if URDOS_EUICCINFO2_MORE_CLAIMS
#define INFO2_INNER "B5"
#define INFO2_LE "B9"
#define INFO2_LEN 0xB9u
#elif URDOS_EUICCINFO2_UICC_CAPABILITY_BITS
#define INFO2_INNER "A5"
#define INFO2_LE "A9"
#define INFO2_LEN 0xA9u
#else
#define INFO2_INNER "A4"
#define INFO2_LE "A8"
#define INFO2_LEN 0xA8u
#endif

static void test_selection(void)
{
    unsigned b;

    /* A card that is a file system alone: the name is nobody's, and P2 '00' is no SELECT of TS 102 221 (as before). */
    fresh();
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6A86u);
    CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6D00u);

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        fresh_on(test_stored_backing(b), 0u);
        CHECK(card.platform != NULL);
        /* STORE DATA with no domain selected: the card has no such instruction there. */
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6D00u);
        /*
         * The selection: '6F' { '84' the AID, 'A5' { '9F65' 'FF' }, 'E0' { '82' 2.7.0 }, 'E1' { '80' enabledProfile } }.
         * Case 4 over T=0: '61 XX', then the data.
         */
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("00C0000027"), 0x9000u);
        CHECK(data_is("6F25" "8410" ISD_R "A504" "9F6501FF" "E005" "8203020700" "E104" "80020640"));
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ISD_R);
        /* The name cut at its right end finds it too; the next occurrence of the registered prefix is the ECASD, and after it there is none. */
        CHECK_EQ_U(run_hex("00A4040005A000000559"), 0x6127u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ISD_R);
        CHECK_EQ_U(run_hex("00A4040205A000000559"), 0x611Au);
        CHECK_EQ_U(run_hex("00C000001A"), 0x9000u);
        CHECK(data_is("6F18" "8410" ECASD "A504" "9F6501FF"));
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
        CHECK_EQ_U(run_hex("00A4040205A000000559"), 0x6A82u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
        /* A name shorter than the registered identifier names no domain: it is the file system's to answer, as on a card that is no eUICC. */
        CHECK_EQ_U(run_hex("00A4040004A0000005"), 0x6A86u);
        CHECK_EQ_U(run_hex("00A4040001A0"), 0x6A86u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
        /* The ECASD by its whole name; a name of the same length that is neither; one octet too many. */
        CHECK_EQ_U(run_hex("00A4040010" ECASD), 0x611Au);
        CHECK_EQ_U(run_hex("00A4040010A0000005591010FFFFFFFF8900000300"), 0x6A86u);
        CHECK_EQ_U(run_hex("00A4040011" ISD_R "00"), 0x6A86u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
        /* STORE DATA is the ISD-R's: the ECASD has none of ES10. */
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6D00u);
        /* On a logical channel, as the console does it; the basic channel keeps its own selection. */
        CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
        CHECK(data_is("01"));
        CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("01C0000027"), 0x9000u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ISD_R);
        CHECK_EQ_U(run_hex("00A40004023F00") & 0xFF00u, 0x6100u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ECASD);
        /* An application of the file system selected on a channel ends the domain's selection there. */
        CHECK_EQ_U(run_hex("01A4040C07A0000000871002"), 0x9000u);
        CHECK_EQ_U(run_hex("81E29100" "06" GET_EID), 0x6D00u);
        /* A reset ends it everywhere, and what the terminal declared with it: the card's own power-on, and a power cycle of the whole. */
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ISD_R);
        urdos_card_power_off(&card);
        urdos_card_power_on(&card);
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6D00u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK(power_cycle());
        CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_NONE);
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6D00u);
    }
}

/*
 * GET DATA at the keyless ISD-R and at the ECASD (the reference-card comparison, row 6): no object but the empty
 * Key Information Template, '6A 88' for any other tag (GPCS v2.4 Table 11-31), and no secure channel asked. Case
 * 2 over T = 0: Le '00' for two octets is '6C 02'. Row A2: an ISO class ('0X', '4X')
 * reaches the same handler on any channel (GPCS v2.4 Table 11-27) and gets the value alone (clause 11.3.3.1): for
 * 'E0' with no keys the empty response (CIC v2.1 clause 5.5.2.2); 'CB' stays '6D 00' (CIC v2.1 clause 5.5.2.1).
 */
/*
 * The keyless domains' Card Recognition Data, '73' of GPCS v2.4 Table H-1 (Format
 * 1) with the objects core/src/sd_cmd.c urdos_sd_write_keyless_recognition gives them: '06' {globalPlatform 1}, '60' with
 * {globalPlatform 2 v} and '63' with {globalPlatform 3}.
 */
#define KEYLESS_73 "7321" "06072A864886FC6B01" "600B06092A864886FC6B020203" "630906072A864886FC6B03"

/*
 * The answer read as Card Recognition Data, written apart from the card's writer: a '73' whose content is TLVs of one
 * octet of length each, its first the '06' of {globalPlatform 1} (Table H-1, "Mandatory"), then '60' and '63' with an
 * '06' each whose OID is {globalPlatform 2 ...} and {globalPlatform 3}, nothing behind the '73'.
 */
static bool parses_as_recognition(const uint8_t *p, size_t n)
{
    static const uint8_t GP[6] = { 0x2Au, 0x86u, 0x48u, 0x86u, 0xFCu, 0x6Bu };
    size_t at = 2u;
    bool management = false;
    bool identification = false;

    if (n < 2u || p[0] != 0x73u || p[1] != n - 2u || n < 11u || p[2] != 0x06u || p[3] != 7u || memcmp(&p[4], GP, 6u) != 0 ||
        p[10] != 0x01u) {
        return false;
    }
    at = 11u;
    while (at < n) {
        uint8_t tag;
        uint8_t len;

        if (at + 2u > n) {
            return false;
        }
        tag = p[at];
        len = p[at + 1u];
        if (at + 2u + len > n || len < 9u || p[at + 2u] != 0x06u || p[at + 3u] != len - 2u || memcmp(&p[at + 4u], GP, 6u) != 0) {
            return false;
        }
        if (tag == 0x60u && p[at + 10u] == 0x02u) {
            management = true;
        } else if (tag == 0x63u && p[at + 10u] == 0x03u && len == 9u) {
            identification = true;
        } else {
            return false;
        }
        at += 2u + len;
    }
    return management && identification;
}

/* Whether the card takes the fifth octet of a five-octet header as Le (T=0's question, urdos_card_p3_is_le). */
static bool p3_is_le(const char *hex)
{
    uint8_t header[5] = { 0u, 0u, 0u, 0u, 0u };

    CHECK_EQ_U(hex_bytes(hex, header, sizeof(header)), 5u);
    return urdos_card_p3_is_le(&card, header);
}

static void test_get_data(void)
{
    static const char *const domains[2] = { "00A4040010" ISD_R, "00A4040010" ECASD };
    unsigned b;
    unsigned d;

    /* A card that is a file system alone has no domain: GET DATA is no instruction of it. */
    fresh();
    CHECK_EQ_U(run_hex("80CA00E002"), 0x6D00u);
    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        fresh_on(test_stored_backing(b), 0u);
        /* No domain selected: as before. */
        CHECK_EQ_U(run_hex("80CA00E002"), 0x6D00u);
        for (d = 0u; d < 2u; d++) {
            CHECK_EQ_U(run_hex(domains[d]) & 0xFF00u, 0x6100u);
            CHECK(!card.sel.domain_platform);
            CHECK_EQ_U(run_hex("80CA00E000"), 0x6C02u);
            CHECK_EQ_U(run_hex("80CA00E002"), 0x9000u);
            CHECK(data_is("E000"));
            /* A9: '66', the domain's Card Recognition Data (GPCS v2.4 clause 11.3.2.1). */
            CHECK_EQ_U(run_hex("80CA006600"), 0x6C25u);
            CHECK_EQ_U(run_hex("80CA006625"), 0x9000u);
            CHECK(data_is("6623" KEYLESS_73));
            CHECK(out_len == 0x25u + 2u && out[0] == 0x66u && out[1] == 0x23u && parses_as_recognition(&out[2], out_len - 4u));
            /* A8: '2F00' with its tag list '5C 00' (clause 11.3.2.2), a case 4 command: no application under these domains. */
            CHECK_EQ_U(run_hex("80CA2F00025C00"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA2F00025C0000"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA2F00025C01"), 0x6A80u);
            CHECK_EQ_U(run_hex("80CA2F00035C0000"), 0x6A80u);
            CHECK_EQ_U(run_hex("80CA2F0000"), 0x6A80u);
            /* Over T=0 the header alone says the same: '2F00' carries data, '66' and 'E0' an Le (urdos_card_p3_is_le). */
            CHECK(!p3_is_le("80CA2F0002"));
            CHECK(!p3_is_le("00CA2F0002"));
            CHECK(p3_is_le("80CA006600"));
            CHECK(p3_is_le("00CA00E000"));
            /* The other tags of a case 4 command take their data field too, and are not held: 'E1' names a key. */
            CHECK(!p3_is_le("80CA00E102"));
            CHECK_EQ_U(run_hex("80CA00E1025C00"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA004200"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA00D500"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA00FE00"), 0x6A88u);
            CHECK_EQ_U(run_hex("80CA00E100"), 0x6A88u);
            /* 'E0' under another P1 is another tag ('01 E0'): not held either. */
            CHECK_EQ_U(run_hex("80CA01E000"), 0x6A88u);
            /* A data field: P3 is Le, so the length rule refuses it before the handler (clause 11.3.2.2: empty). */
            CHECK_EQ_U(run_hex("80CA00E00100"), 0x6700u);
            /* ('80 CB' is RETRIEVE DATA of TS 102 221 v18.4 Table 10.5, the card's own command, not GET DATA.) */
            /* An ISO class: the value alone, empty for the template with no keys; the tags it does not hold as before. */
            CHECK_EQ_U(run_hex("00CA00E000"), 0x9000u);
            CHECK(data_is(""));
            CHECK_EQ_U(run_hex("00CA00E002"), 0x9000u);
            CHECK(data_is(""));
            CHECK_EQ_U(run_hex("00CA006600"), 0x6C23u);
            CHECK_EQ_U(run_hex("00CA006623"), 0x9000u);
            CHECK(data_is(KEYLESS_73));
            CHECK(out_len > 2u && parses_as_recognition(out, out_len - 2u));
            CHECK_EQ_U(run_hex("00CA2F00025C00"), 0x6A88u);
            CHECK_EQ_U(run_hex("00CA2F00025C01"), 0x6A80u);
            /* A data field with any other tag: P3 is Le as before. */
            CHECK_EQ_U(run_hex("80CA0066025C00"), 0x6700u);
            CHECK_EQ_U(run_hex("00CA00FE00"), 0x6A88u);
            CHECK_EQ_U(run_hex("00CA01E000"), 0x6A88u);
            CHECK_EQ_U(run_hex("00CA00E00100"), 0x6700u);
            CHECK_EQ_U(run_hex("00CB00E000"), 0x6D00u);
            /* On a logical channel, as an IPA reaches the ISD-R. */
            CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
            CHECK_EQ_U(run_hex(d == 0u ? "01A4040010" ISD_R : "01A4040010" ECASD) & 0xFF00u, 0x6100u);
            CHECK_EQ_U(run_hex("81CA00E002"), 0x9000u);
            CHECK(data_is("E000"));
            CHECK_EQ_U(run_hex("81CA00FE00"), 0x6A88u);
            CHECK_EQ_U(run_hex("01CA00E000"), 0x9000u);
            CHECK(data_is(""));
            CHECK_EQ_U(run_hex("01CA00D500"), 0x6A88u);
            CHECK_EQ_U(run_hex("81CA2F00025C00"), 0x6A88u);
            CHECK_EQ_U(run_hex("81CA006625"), 0x9000u);
            CHECK(data_is("6623" KEYLESS_73));
            CHECK_EQ_U(run_hex("01CB00E000"), 0x6D00u);
            CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
        }
        /*
         * An extended logical channel (TS 102 221 v18.4 Table 10.4a: '4X' ISO, 'CX' GlobalPlatform), open once the terminal
         * declared them ('81' of TERMINAL CAPABILITY): channel 4 after 1 to 3.
         */
        CHECK_EQ_U(run_hex("80AA000004A9028100"), 0x9000u);
        for (d = 1u; d <= 4u; d++) {
            CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
            CHECK(data_is(d == 1u ? "01" : d == 2u ? "02" : d == 3u ? "03" : "04"));
        }
        CHECK_EQ_U(run_hex("40A4040010" ISD_R) & 0xFF00u, 0x6100u);
        CHECK_EQ_U(run_hex("40CA00E000"), 0x9000u);
        CHECK(data_is(""));
        CHECK_EQ_U(run_hex("C0CA00E002"), 0x9000u);
        CHECK(data_is("E000"));
        CHECK_EQ_U(run_hex("40CA004500"), 0x6A88u);
        CHECK_EQ_U(run_hex("40CB00E000"), 0x6D00u);
        CHECK_EQ_U(run_hex("0070800400"), 0x9000u);
        /* The USIM selected again: GET DATA is no instruction of it. */
        CHECK_EQ_U(run_hex("00A4040C07A0000000871002"), 0x9000u);
        CHECK_EQ_U(run_hex("80CA00E002"), 0x6D00u);
        CHECK_EQ_U(run_hex("00CA00E002"), 0x6D00u);
    }
}

static void test_store_data(void)
{
    unsigned b;

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        fresh_on(test_stored_backing(b), 0u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        /* Nothing declared: every function the gate knows is closed, '69 85'; what it does not know is unknown, '6A 88'. */
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6985u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF7F00"), 0x6A88u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF4E00"), 0x6A88u);
        /* IpaeActivationRequest is no ES10 function the gate closes (SGP.32 v1.3 clause 3.8.4): its own refusal, '6A 80'. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF4200"), 0x6A80u);
        CHECK_EQ_U(run_hex("80E29100" "02" "8000"), 0x6A88u);
        /* Not one DER object and nothing else: '6A 80'. */
        CHECK_EQ_U(run_hex("80E29100" "05" "BF3E035C01"), 0x6A80u);
        CHECK_EQ_U(run_hex("80E29100" "07" GET_EID "00"), 0x6A80u);
        CHECK_EQ_U(run_hex("80E29100" "04" "BF3E8000"), 0x6A80u);
        CHECK_EQ_U(run_hex("80E29100" "01" "BF"), 0x6A80u);
        /* P1 is '11' or '91', or '10' and '90' for the three state functions alone; a data field there has to be. */
        CHECK_EQ_U(run_hex("80E29000" "06" GET_EID), 0x6A86u);
        /* In two blocks: the form is known with the last one; the two blocks of one request are of one form. */
        CHECK_EQ_U(run_hex("80E21000" "03" "BF3E03"), 0x9000u);
        CHECK_EQ_U(run_hex("80E29001" "03" "5C015A"), 0x6A86u);
        CHECK_EQ_U(run_hex("80E21100" "03" "BF3E03"), 0x9000u);
        CHECK_EQ_U(run_hex("80E29001" "03" "5C015A"), 0x6A86u);
        CHECK_EQ_U(run_hex("80E21000" "03" "BF3E03"), 0x9000u);
        CHECK_EQ_U(run_hex("80E29101" "03" "5C015A"), 0x6A86u);
        CHECK_EQ_U(run_hex("80E29000" "03" "BF7F00"), 0x6A86u);
        CHECK_EQ_U(run_hex("80E28100" "06" GET_EID), 0x6A86u);
        CHECK_EQ_U(run_hex("80E29500" "06" GET_EID), 0x6A86u);
        CHECK_EQ_U(run_hex("80E2B100" "06" GET_EID), 0x6A86u);
        CHECK_EQ_U(run_hex("80E29100"), 0x6700u);

        /* The gate, per declaration. With the IPAd: its functions, and none that only an LPAd opens. */
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6115u);         /* open: the EID waits */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2E00"), 0x6115u);        /* GetEUICCChallenge: open, and answered: 16 octets of challenge */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF5100"), 0x6A80u);        /* LoadEuiccPackage: the IPAd's, open, and an empty request is none */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3100"), 0x6985u);        /* EnableProfile: the LUId's */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2800"), 0x6985u);        /* ListNotification: the LPDd's */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3F00"), 0x6985u);        /* SetDefaultDpAddress of SGP.22: the LDSd's */
        /* With the LPAd: ES10a, b and c, and none of the IPAd's own. */
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3100"), 0x6A80u);        /* EnableProfile: open, and an empty request is none */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2800"), 0x6105u);        /* ListNotification: open, and answered (the list empty) */
        CHECK_EQ_U(run_hex("80E29100" "05" "BF3F028000"), 0x6106u);    /* SetDefaultDpAddress of SGP.22, an address of nothing: answered */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF5100"), 0x6985u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF6400"), 0x6985u);
        /* One bit of '83' opens its interface and no other. */
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex("80AA000005A903830102"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2800"), 0x6105u);        /* ListNotification: open, and answered (the list empty) */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3100"), 0x6985u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3F00"), 0x6985u);

        /* A request in blocks: P1 '11' for more, '91' for the last, P2 counting from 0; '90 00' and nothing after each that is not the last. */
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
        CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("81E21100" "02" "BF3E"), 0x9000u);
        CHECK_EQ_U(run_hex("81E21101" "02" "035C"), 0x9000u);
        CHECK(card.isdr.collecting && card.isdr.request_len == 4u);
        CHECK_EQ_U(run_hex("81E29102" "02" "015A"), 0x6115u);
        CHECK(!card.isdr.collecting && card.isdr.request_len == 0u);
        CHECK_EQ_U(run_hex("01C0000015"), 0x9000u);
        CHECK(data_is("BF3E12" "5A10" TEST_EID));
        /* A block out of its order, twice the same, or a later one with no first: refused, and what was put together is dropped. */
        CHECK_EQ_U(run_hex("81E21100" "02" "BF3E"), 0x9000u);
        CHECK_EQ_U(run_hex("81E21102" "02" "035C"), 0x6A86u);
        CHECK_EQ_U(run_hex("81E29101" "02" "035C"), 0x6A86u);
        CHECK_EQ_U(run_hex("81E21100" "02" "BF3E"), 0x9000u);
        CHECK_EQ_U(run_hex("81E21101" "02" "035C"), 0x9000u);
        CHECK_EQ_U(run_hex("81E21101" "02" "035C"), 0x6A86u);
        CHECK_EQ_U(run_hex("81E29102" "02" "015A"), 0x6A86u);
        /* A first block begins again whatever came before. */
        CHECK_EQ_U(run_hex("81E21100" "02" "BF3E"), 0x9000u);
        CHECK_EQ_U(run_hex("81E29100" "06" GET_EID), 0x6115u);
        /* The blocks of a request are one channel's: the same block number from another channel does not continue it. */
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("81E21100" "02" "BF3E"), 0x9000u);
        CHECK_EQ_U(run_hex("80E29101" "04" "035C015A"), 0x6A86u);
        /* More than the card puts together: refused at the block that would pass the room, with nothing kept. */
        {
            char block[16 + 2 * 250 + 1];
            unsigned n;
            unsigned sw = 0x9000u;

            for (n = 0u; n < 8u && sw == 0x9000u; n++) {
                size_t at = (size_t)snprintf(block, sizeof(block), "81E211%02XFA", n);

                memset(&block[at], 'A', 500u);
                block[at + 500u] = '\0';
                sw = run_hex(block);
            }
            CHECK_EQ_U(sw, 0x6A84u);
            CHECK_EQ_U(n, URDOS_ISDR_REQUEST_MAX / 250u + 1u);
            CHECK(!card.isdr.collecting && card.isdr.request_len == 0u);
        }
    }
}

/* A response longer than `pending` holds: each GET RESPONSE takes a piece and '61 XX' names the next, to the status of the command. */
static void test_long_response(void)
{
    static uint8_t long_response[700];
    uint8_t got[URDOS_RESPONSE_MAX + 2u];
    size_t n;
    unsigned i;

    fresh();
    for (i = 0u; i < sizeof(long_response); i++) {
        /* No two pieces of 256 alike: a piece handed out twice is not the response. */
        long_response[i] = (uint8_t)(i * 7u + (i / 256u) * 13u + 1u);
    }
    urdos_pending_set(&card, long_response, 256u, URDOS_SW_OK);
    urdos_pending_more(&card, &long_response[256], (uint16_t)(sizeof(long_response) - 256u));
    /* An Le that is not what waits: '6C 00', and nothing moves. */
    n = urdos_pending_deliver(&card, 0x10u, got);
    CHECK(n == 18u && got[16] == 0x61u && got[17] == 0xF0u);
    n = urdos_pending_deliver(&card, 0xF0u, got);
    CHECK(n == 242u && memcmp(got, &long_response[16], 240u) == 0 && got[240] == 0x61u && got[241] == 0x00u);
    n = urdos_pending_deliver(&card, 0x00u, got);
    CHECK(n == 258u && memcmp(got, &long_response[256], 256u) == 0 && got[256] == 0x61u && got[257] == 188u);
    n = urdos_pending_deliver(&card, 0x01u, got);
    CHECK(n == 3u && got[0] == long_response[512] && got[1] == 0x61u && got[2] == 187u);
    n = urdos_pending_deliver(&card, 187u, got);
    CHECK(n == 189u && memcmp(got, &long_response[513], 187u) == 0 && got[187] == 0x90u && got[188] == 0x00u);
    CHECK(card.pending_len == 0u && card.pending_more == NULL && card.pending_more_len == 0u);
    /* Another command drops all of it, what lies with its owner too. */
    urdos_pending_set(&card, long_response, 256u, URDOS_SW_OK);
    urdos_pending_more(&card, &long_response[256], 100u);
    CHECK_EQ_U(run_hex("00A40004023F00") & 0xFF00u, 0x6100u);
    CHECK(card.pending_more == NULL && card.pending_more_len == 0u);
    CHECK_EQ_U(run_hex("00C0000000") & 0xFF00u, 0x6C00u);
    /* Exactly two pieces, and nothing where there is no more. */
    urdos_pending_set(&card, long_response, 256u, URDOS_SW_OK);
    urdos_pending_more(&card, &long_response[256], 256u);
    n = urdos_pending_deliver(&card, 0x00u, got);
    CHECK(n == 258u && got[256] == 0x61u && got[257] == 0x00u);
    n = urdos_pending_deliver(&card, 0x00u, got);
    CHECK(n == 258u && memcmp(got, &long_response[256], 256u) == 0 && got[256] == 0x90u && got[257] == 0x00u);
    urdos_pending_more(&card, NULL, 5u);
    CHECK(card.pending_more == NULL && card.pending_more_len == 0u);
    urdos_pending_more(&card, long_response, 0u);
    CHECK(card.pending_more == NULL && card.pending_more_len == 0u);
}

static void test_gate_table(void)
{
    /* The table against a second writing of it: the tags each declaration opens. */
    static const uint8_t ipad[] = { 0x3C, 0x20, 0x22, 0x2E, 0x38, 0x21, 0x36, 0x41, 0x2B, 0x30, 0x43, 0x2D, 0x3E, 0x56, 0x51, 0x55, 0x57,
                                    0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x64, 0x65 };
    static const uint8_t luid[] = { 0x2D, 0x31, 0x32, 0x33, 0x34, 0x3E, 0x29 };
    /* 0x44: LoadRpmPackage of SGP.22 v3.1 clause 5.7.25, an LPAd's alone (urdos/rpm.h).
     * The ES10b and ES10a functions of SGP.22 v3.1 (clauses 5.7.24, 5.7.26 to 5.7.29). */
    static const uint8_t lpdd[] = { 0x21, 0x36, 0x2E, 0x20, 0x22, 0x28, 0x2B, 0x30, 0x35, 0x38, 0x41, 0x43, 0x44, 0x4B, 0x4D, 0x60, 0x62 };
    static const uint8_t ldsd[] = { 0x3C, 0x3F, 0x45 };
    static const struct {
        const uint8_t *tags;
        size_t count;
        uint8_t who;
    } rows[] = { { ipad, sizeof(ipad), URDOS_DEVICE_IPAD }, { luid, sizeof(luid), URDOS_DEVICE_LUID }, { lpdd, sizeof(lpdd), URDOS_DEVICE_LPDD },
                 { ldsd, sizeof(ldsd), URDOS_DEVICE_LDSD } };
    unsigned tag;
    unsigned r;
    size_t i;
    unsigned known = 0u;

    for (tag = 0u; tag < 0x400u; tag++) {
        uint8_t want = 0u;

        for (r = 0u; r < 4u; r++) {
            for (i = 0u; i < rows[r].count; i++) {
                want = (uint8_t)(want | ((rows[r].tags[i] == tag) ? rows[r].who : 0u));
            }
        }
        CHECK_EQ_U(urdos_isdr_gate(tag), want);
        known += (want != 0u) ? 1u : 0u;
    }
    /* E2's 0x44 and E3's 0x5B and 0x5C (36), E1's five of SGP.22 v3.1 (41). */
    CHECK_EQ_U(known, 41u);
}

/* The functions that are built, through the card: each request as the terminal sends it, each answer whole. */
/* The member of EUICCInfo2 ('BF22', in out) with this one-octet tag, NULL when it has none; its length in *len. */
static const uint8_t *info2_member(const uint8_t *at, size_t n, uint8_t tag, size_t *len)
{
    size_t i = 0u;

    while (i + 2u <= n) {
        uint8_t t = at[i];
        size_t l = at[i + 1u];
        size_t head = 2u;

        if (l == 0x81u && i + 3u <= n) {
            l = at[i + 2u];
            head = 3u;
        }
        if (i + head + l > n) {
            return NULL;
        }
        if (t == tag) {
            *len = l;
            return &at[i + head];
        }
        i += head + l;
    }
    return NULL;
}

/* Bit n of a BIT STRING's value (its first octet the unused bits); false past its end. */
static bool bit_set(const uint8_t *value, size_t len, uint32_t n)
{
    return len >= 1u && 1u + n / 8u < len && (value[1u + n / 8u] & (0x80u >> (n % 8u))) != 0u;
}

/*
 * With the holds lifted (both options on, the default) EUICCInfo2 declares what the build has,
 * member by member, each held to its source here rather than to octets: uiccCapability to
 * urdos_saip_capability_built bit by bit (SGP.22 v2.7 clause 5.7.8), ts102241Version to the
 * applet runtime's bit 14 (the clause leaves it out when the eUICC has no applet runtime),
 * globalplatformVersion to URDOS_ISDR_GP_VERSION, rspCapability to urdos_isdr_rsp_capability,
 * treProperties isDiscrete; in iotSpecificInfo (SGP.32 v1.3 clause 5.9.2) fallbackSupported
 * and fallbackAllowedUpdateSupported (the Fallback Mechanism is built, core/src/psmo.c), and
 * ecallSupported to urdos_emergency_supported (the Emergency Mechanism, core/src/emergency.c).
 * With an option off, its members are the recorded download's (absent).
 */
static void info2_against_build(void)
{
    static const uint8_t gp[3] = URDOS_ISDR_GP_VERSION;
    const uint8_t *body = &out[4];
    size_t n = out_len >= 6u ? out_len - 6u : 0u;
    const uint8_t *m;
    size_t len = 0u;
    uint32_t bit;
    uint32_t rsp;

    CHECK(out_len >= 6u && out[0] == 0xBFu && out[1] == 0x22u && out[2] == 0x81u);
    m = info2_member(body, n, 0x85u, &len);
    CHECK(m != NULL);
    for (bit = 0u; m != NULL && bit < 40u; bit++) {
        bool held = (!URDOS_EUICCINFO2_UICC_CAPABILITY_BITS && (bit == 12u || bit == 13u || bit == 20u || bit == 31u || bit == 38u)) ||
                    (!URDOS_EUICCINFO2_MORE_CLAIMS && (bit == 10u || bit == 11u || bit == 30u || bit == 32u || bit == 33u));

        if (bit_set(m, len, bit) != (urdos_saip_capability_built(bit) && !held)) {
            printf("  uiccCapability bit %u: declared %d, built %d\n", (unsigned)bit, (int)bit_set(m, len, bit),
                   (int)urdos_saip_capability_built(bit));
            CHECK(false);
        }
    }
    m = info2_member(body, n, 0x86u, &len);
    CHECK((m != NULL) == (URDOS_EUICCINFO2_MORE_CLAIMS && urdos_saip_capability_built(14u)));
    m = info2_member(body, n, 0x87u, &len);
    CHECK(URDOS_EUICCINFO2_MORE_CLAIMS ? (m != NULL && len == 3u && memcmp(m, gp, 3u) == 0) : m == NULL);
    m = info2_member(body, n, 0x88u, &len);
    CHECK(m != NULL);
    rsp = urdos_isdr_rsp_capability(&card);
    for (bit = 0u; m != NULL && URDOS_EUICCINFO2_MORE_CLAIMS && bit < URDOS_ES10_RSP_CAPABILITY_BITS; bit++) {
        if (bit_set(m, len, bit) != ((rsp & (1u << bit)) != 0u)) {
            printf("  rspCapability bit %u: declared %d, the card's %d\n", (unsigned)bit, (int)bit_set(m, len, bit), (int)((rsp >> bit) & 1u));
            CHECK(false);
        }
    }
    m = info2_member(body, n, 0x8Du, &len);
    CHECK(URDOS_EUICCINFO2_MORE_CLAIMS ? (m != NULL && len == 2u && m[1] == 0x80u) : m == NULL);
    m = info2_member(body, n, 0xB4u, &len);
    CHECK(m != NULL);
    if (m != NULL) {
        const uint8_t *flag;
        size_t flag_len = 0u;

        flag = info2_member(m, len, 0x81u, &flag_len);
        CHECK((flag != NULL) == (URDOS_EUICCINFO2_MORE_CLAIMS && urdos_emergency_supported(&card)));
        CHECK(flag == NULL || flag_len == 0u);
        flag = info2_member(m, len, 0x82u, &flag_len);
        CHECK((flag != NULL) == (URDOS_EUICCINFO2_MORE_CLAIMS || urdos_ipae_supported(&card)));
        flag = info2_member(m, len, 0x83u, &flag_len);
        CHECK((flag != NULL) == (URDOS_EUICCINFO2_MORE_CLAIMS || urdos_ipae_supported(&card)));
    }
}

static void test_functions(void)
{
    static uint8_t whole[URDOS_ISDR_RESPONSE_MAX];
    unsigned b;

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        size_t len = 0u;
        unsigned sw;
        unsigned i;

        fresh_on(test_stored_backing(b), 0u);
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);

        /* GetEID (SGP.22 v2.7 clause 5.7.20): 'BF3E' { '5A' the EID }; another tag list is no data the card has; a request that is no request, '6A 80'. */
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6115u);
        CHECK_EQ_U(run_hex("00C0000015"), 0x9000u);
        CHECK(data_is("BF3E12" "5A10" TEST_EID));
        CHECK_EQ_U(run_hex("80E29100" "06" "BF3E035C014F"), 0x6A88u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3E00"), 0x6A80u);
        CHECK_EQ_U(run_hex("80E29100" "06" "BF3E035D015A"), 0x6A80u);

        /* GetEUICCInfo1 (clause 5.7.8): 'BF20' { '82' 2.7.0, 'A9' and 'AA' the two CI key identifiers }. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2000"), 0x6164u);
        CHECK_EQ_U(run_hex("00C0000064"), 0x9000u);
        CHECK(data_is("BF2061" "8203020700" "A92C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP "AA2C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP));
        CHECK_EQ_U(run_hex("80E29100" "05" "BF20028000"), 0x6164u); /* a member of a later version behind the last: passed over */

        /* The configured addresses (clause 5.7.3): no default SM-DP+ address at first, and a Root SM-DS address of no octets. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x6105u);
        CHECK_EQ_U(run_hex("00C0000005"), 0x9000u);
        CHECK(data_is("BF3C02" "8100"));
        /* SetDefaultDpAddress in the form of SGP.22 (clause 5.7.4) and of SGP.32 (clause 5.9.25); the address is there afterwards, also after a power cycle. */
        CHECK_EQ_U(run_hex("80E29100" "16" "BF3F13" "8011" "736D64702E6578616D706C652E74657374"), 0x6106u);
        CHECK_EQ_U(run_hex("00C0000006"), 0x9000u);
        CHECK(data_is("BF3F03" "800100"));
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x6118u);
        CHECK_EQ_U(run_hex("00C0000018"), 0x9000u);
        CHECK(data_is("BF3C15" "8011" "736D64702E6578616D706C652E74657374" "8100"));
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x6118u);
        CHECK_EQ_U(run_hex("80E29100" "0A" "BF6507" "8005" "612E622E63"), 0x6106u);
        CHECK_EQ_U(run_hex("00C0000006"), 0x9000u);
        CHECK(data_is("BF6503" "800100"));
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x610Cu);
        CHECK_EQ_U(run_hex("00C000000C"), 0x9000u);
        CHECK(data_is("BF3C09" "8005" "612E622E63" "8100"));
        /* An address of no octets removes it; one that is no UTF-8 is no request. */
        CHECK_EQ_U(run_hex("80E29100" "05" "BF3F028000"), 0x6106u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x6105u);
        CHECK_EQ_U(run_hex("80E29100" "07" "BF3F048002C328"), 0x6A80u);
        /*
         * The Root SM-DS address the card is made with (URDOS_PLATFORM_ROOT_DS_ADDRESS, SGP.22 v2.7 clause 2.4.9) is
         * answered in '81'; no function of ES10 changes it. testrootsmds.example.com, SGP.23 v1.14's #TEST_ROOT_DS_ADDRESS.
         */
        {
            static const char root[] = "testrootsmds.example.com";

            CHECK(urdos_tx_begin(&card.platform->tx));
            CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_ROOT_DS_ADDRESS, (const uint8_t *)root, sizeof(root) - 1u),
                       URDOS_PLATFORM_OK);
            CHECK(urdos_tx_commit(&card.platform->tx));
            CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x611Du);
            CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
            CHECK(data_is("BF3C1A" "8118" "74657374726F6F74736D64732E6578616D706C652E636F6D"));
            CHECK_EQ_U(run_hex("80E29100" "16" "BF3F13" "8011" "736D64702E6578616D706C652E74657374"), 0x6106u);
            CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x6130u);
            CHECK_EQ_U(run_hex("00C0000030"), 0x9000u);
            CHECK(data_is("BF3C2D" "8011" "736D64702E6578616D706C652E74657374" "8118" "74657374726F6F74736D64732E6578616D706C652E636F6D"));
            CHECK_EQ_U(run_hex("80E29100" "05" "BF3F028000"), 0x6106u);
        }
        /*
         * A segment of a Bound Profile Package with no RSP session: '69 85' (SGP.22 v2.7 clause 5.7.6: "If this function is
         * called when there is no RSP session ... '6A 88' ... or '69 85'"), a header that is no whole TLV ('A3') and a
         * whole one ('88') alike, not the answers of a request that is no function.
         */
        CHECK_EQ_U(run_hex("80E29100" "04" "A3820100"), 0x6985u);
        CHECK_EQ_U(run_hex("80E29100" "05" "8803010203"), 0x6985u);
        CHECK_EQ_U(run_hex("80E29100" "04" "A0820100"), 0x6985u);

        /*
         * GetEUICCInfo2 in the form of SGP.32 v1.3 clause 5.9.2, member by member: the package versions 2.3.1 and (under
         * [15]) 3.4.1, the version 2.7.0, the firmware 1.0.0; the extended card resources with no application, the free
         * memory that can still be promised and no volatile memory; the capabilities of the build (USIM, ISIM, Milenage,
         * both Tuak, the test algorithm, BER-TLV files, GET IDENTITY, both ECIES profiles, and the IoT Minimal Profile (bit
         * 31), the SSIM with EAP-AKA' (bit 38) and the EAP client (bit 13), declared only in the build with
         * euiccinfo2_uicc_capability_bits (INFO2_LEN, INFO2_CAPABILITY); GBA for the USIM and the ISIM, EF eAKA, SUCI NSWO
         * and the NID and the further members, declared only with euiccinfo2_more_claims; additionalProfile clear, the
         * registry being full; the CI keys twice; PPR1 and PPR2 forbidden; the protection profile version of a field-test
         * eUICC; no accreditation number; ipaMode ipad; iotVersion 1.3.0. The further members: globalplatformVersion 2.4.0,
         * rspCapability testProfileSupport, deviceInfoExtensibilitySupport and serviceSpecificDataSupport, treProperties
         * isDiscrete, fallbackSupported and fallbackAllowedUpdateSupported; ecallSupported with the Emergency Mechanism.
         */
        {
            uint32_t free_octets = (uint32_t)urdos_platform_room_pages(card.platform) * card.platform->unit;
            char want[512];

            /* The tests' platform has two slots and both are taken (the profile, the default file system): no additional profile, and a bit string with no bit set is one octet. */
            CHECK_EQ_U(run_hex("80E29100" "03" "BF2200"), 0x6100u | INFO2_LEN);
            CHECK_EQ_U(run_hex("00C00000" INFO2_LE), 0x9000u);
            (void)snprintf(want, sizeof(want),
                           "BF2281" INFO2_INNER "8103020301" "8203020700" "8303010000" "840F" "810100" "8204%08X" "830400000000" INFO2_CAPABILITY
                           INFO2_GP INFO2_RSP "A92C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP "AA2C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP
                           "99020560" "0403FFFFFF" "0C00" INFO2_TRE "AF05" "0403030401" "900100" INFO2_IOT,
                           (unsigned)free_octets);
            CHECK(data_is(want));
            info2_against_build();

            /*
             * With a RAT on the platform (URDOS_PLATFORM_RAT; SGP.22 v2.7 clause 2.9.2) of #PPRS_ALLOWED (SGP.23 v1.14 Annex
             * D.3.2, page 811; pySim's octets): no PPR is without a rule, and PPR1 is forbidden all the same, "if an Operational Profile is
             * currently installed on the eUICC" (clause 5.7.8): the image's profile is one ('95 01 02'). GetRAT answers the
             * table as it is stored. Taken away again, the table has no rule.
             */
            {
                static const uint8_t pprs_allowed[] = { 0x30u, 0x15u, 0x80u, 0x02u, 0x05u, 0x60u, 0xA1u, 0x0Bu, 0x30u, 0x09u, 0x80u, 0x03u,
                                                        0xEEu, 0xEEu, 0xEEu, 0x81u, 0x00u, 0x82u, 0x00u, 0x82u, 0x02u, 0x07u, 0x80u };

                CHECK(urdos_tx_begin(&card.platform->tx));
                CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_RAT, pprs_allowed, sizeof(pprs_allowed)), URDOS_PLATFORM_OK);
                CHECK(urdos_tx_commit(&card.platform->tx));
                /* The item takes room of its own. */
                free_octets = (uint32_t)urdos_platform_room_pages(card.platform) * card.platform->unit;
                CHECK_EQ_U(run_hex("80E29100" "03" "BF2200"), 0x6100u | INFO2_LEN);
                CHECK_EQ_U(run_hex("00C00000" INFO2_LE), 0x9000u);
                (void)snprintf(want, sizeof(want),
                               "BF2281" INFO2_INNER "8103020301" "8203020700" "8303010000" "840F" "810100" "8204%08X" "830400000000" INFO2_CAPABILITY
                               INFO2_GP INFO2_RSP "A92C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP "AA2C" "0414" TEST_CI_ID_NIST "0414" TEST_CI_ID_BRP
                               "99020640" "0403FFFFFF" "0C00" INFO2_TRE "AF05" "0403030401" "900100" INFO2_IOT,
                               (unsigned)free_octets);
                CHECK(data_is(want));
                CHECK_EQ_U(run_hex("80E29100" "03" "BF4300"), 0x611Cu);
                CHECK_EQ_U(run_hex("00C000001C"), 0x9000u);
                CHECK(data_is("BF4319" "A017" "301580020560A10B30098003EEEEEE8100820082020780"));
                CHECK(urdos_tx_begin(&card.platform->tx));
                CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_RAT, NULL, 0u), URDOS_PLATFORM_OK);
                CHECK(urdos_tx_commit(&card.platform->tx));
                CHECK_EQ_U(run_hex("80E29100" "03" "BF4300"), 0x6105u);
            }
        }

        /*
         * GetProfilesInfo (clause 5.7.15): 'BF2D' { 'A0' { 'E3' a profile } }. With no tag list the members of the
         * default set that the card has: the ICCID '5A', the ISD-P AID '4F' (slot 0's), the state '9F70', the class
         * '95'. '5A' with its ten octets is 12, '4F' 18, '9F70' 4, '95' 3: 37, 'E3 25'; 'A0 27'; 'BF2D 29'; 44 in all.
         */
#define P_ICCID "98880221436587092 1F3"
#define P_AID "A0000005591010FFFFFFFF8900001000"
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2D00"), 0x612Cu);
        CHECK_EQ_U(run_hex("00C000002C"), 0x9000u);
        CHECK(data_is("BF2D29" "A027" "E325" "5A0A" P_ICCID "4F10" P_AID "9F700101" "950102"));
        /* By its ICCID, by its AID, by its class: the same profile; by another of each: the empty list. */
        CHECK_EQ_U(run_hex("80E29100" "11" "BF2D0E" "A00C" "5A0A" P_ICCID), 0x612Cu);
        CHECK_EQ_U(run_hex("80E29100" "11" "BF2D0E" "A00C" "5A0A" "98880221436587092 1F4"), 0x6105u);
        CHECK_EQ_U(run_hex("00C0000005"), 0x9000u);
        CHECK(data_is("BF2D02" "A000"));
        CHECK_EQ_U(run_hex("80E29100" "17" "BF2D14" "A012" "4F10" P_AID), 0x612Cu);
        CHECK_EQ_U(run_hex("80E29100" "17" "BF2D14" "A012" "4F10" "A0000005591010FFFFFFFF8900001100"), 0x6105u);
        CHECK_EQ_U(run_hex("80E29100" "08" "BF2D05" "A003" "950102"), 0x612Cu);
        CHECK_EQ_U(run_hex("80E29100" "08" "BF2D05" "A003" "950100"), 0x6105u);
        /* A tag list: those members and no others, in the order of the type whatever the list's order. */
        /* '5A' is 12 octets and '9F70' 4: 'E3 10', 'A0 12', 'BF2D 14', 23 in all. */
        CHECK_EQ_U(run_hex("80E29100" "08" "BF2D05" "5C03" "9F705A"), 0x6117u);
        CHECK_EQ_U(run_hex("00C0000017"), 0x9000u);
        CHECK(data_is("BF2D14" "A012" "E310" "5A0A" P_ICCID "9F700101"));
        /* A tag ProfileInfo does not have: the function's own error, incorrectInputValues. */
        CHECK_EQ_U(run_hex("80E29100" "06" "BF2D03" "5C01" "5B"), 0x6106u);
        CHECK_EQ_U(run_hex("00C0000006"), 0x9000u);
        CHECK(data_is("BF2D03" "810101"));

        /* A profile that is being installed is none yet: not listed until its record says otherwise. */
        test_work_begins();
        CHECK_EQ_U(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_INSTALLING), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2D00"), 0x6105u);
        CHECK_EQ_U(run_hex("00C0000005"), 0x9000u);
        CHECK(data_is("BF2D02" "A000"));
        test_work_begins();
        CHECK_EQ_U(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2D00"), 0x612Cu);

        /* GetRAT (clause 5.7.22): the table with no rule, 'BF43' { 'A0' and nothing }, as the codec's vector from the module has it. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF4300"), 0x6105u);
        CHECK_EQ_U(run_hex("00C0000005"), 0x9000u);
        CHECK(data_is("BF4302" "A000"));
        /* A member of a later version is passed over (the request has none of its own); a member that is cut is no DER. */
        CHECK_EQ_U(run_hex("80E29100" "05" "BF43028500"), 0x6105u);
        CHECK_EQ_U(run_hex("80E29100" "04" "BF430185"), 0x6A80u);

        /*
         * GetCerts (SGP.32 v1.3 clause 5.9.10): 'BF56' { 'A0' { 'A5' CERT.EUM, 'A6' CERT.EUICC } }, 600 octets and
         * more: '61 00', and a GET RESPONSE a piece until the status of the command. With no key identifier the
         * card's first CI (NIST P-256); with the second CI's, its certificates.
         */
        for (i = 0u; i < 2u; i++) {
            uint8_t curve = (uint8_t)(i + 1u);

            sw = run_hex((i == 0u) ? "80E29100" "03" "BF5600" : "80E29100" "19" "BF5616" "8014" TEST_CI_ID_BRP);
            len = 0u;
            while ((sw & 0xFF00u) == 0x6100u && len < sizeof(whole) - 256u) {
                char get[16];

                (void)snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
                sw = run_hex(get);
                memcpy(&whole[len], out, out_len - 2u);
                len += out_len - 2u;
            }
            CHECK_EQ_U(sw, 0x9000u);
            /* 'BF56 82 LLLL' 'A0 82 LLLL' then each certificate with the first octet of its SEQUENCE retagged ('A5 82', 'A6 82'). */
            CHECK_EQ_U(len, 5u + 4u + TEST_CERT_EUM_LEN + TEST_CERT_EUICC_LEN);
            CHECK(whole[0] == 0xBFu && whole[1] == 0x56u && whole[2] == 0x82u && whole[5] == 0xA0u && whole[6] == 0x82u);
            CHECK(whole[9] == 0xA5u && whole[10] == 0x82u && whole[13] == TEST_CERT_FILL(true, curve) &&
                  whole[9u + TEST_CERT_EUM_LEN - 1u] == TEST_CERT_FILL(true, curve));
            CHECK(whole[9u + TEST_CERT_EUM_LEN] == 0xA6u && whole[9u + TEST_CERT_EUM_LEN + 4u] == TEST_CERT_FILL(false, curve) &&
                  whole[len - 1u] == TEST_CERT_FILL(false, curve));
        }
        /* A key identifier the card does not hold: the function's own error, invalidCiPKId. */
        CHECK_EQ_U(run_hex("80E29100" "19" "BF5616" "8014" "0000000000000000000000000000000000000000"), 0x6106u);
        CHECK_EQ_U(run_hex("00C0000006"), 0x9000u);
        CHECK(data_is("BF5603" "810101"));
        /* A command between two pieces of a long answer drops what was left of it. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF5600"), 0x6100u);
        CHECK_EQ_U(run_hex("00C0000000"), 0x6100u);
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6115u);
        CHECK_EQ_U(run_hex("00C0000015"), 0x9000u);
        CHECK(data_is("BF3E12" "5A10" TEST_EID));
        /* Nothing waits any more: the card's answer to a GET RESPONSE with nothing to give. */
        CHECK_EQ_U(run_hex("00C0000000"), 0x6F00u);
    }
}

/*
 * An eUICC with no enabled profile (every card before its first download, and after a DisableProfile): the device has
 * the default file system, "at least the MF" (SGP.22 v2.7 clause 3.4.3), and the ISD-R is there as with a profile.
 */
static void test_no_profile(void)
{
    unsigned b;

    fresh();
    CHECK(!test_disable_profile());
    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        uint8_t first[8];

        fresh_on(test_stored_backing(b), 0u);
        CHECK(test_disable_profile());
        CHECK(card.platform != NULL && urdos_card_has_files(&card));
        /* The MF is there and nothing of the profile: its USIM is not found, its EF.ICCID neither. */
        CHECK_EQ_U(run_hex("00A40004023F00") & 0xFF00u, 0x6100u);
        /*
         * The MF's FCP has one security attribute (TS 102 221 v18.4 Table
         * 11.3, "C4: Exactly one shall be present"), its own rule in the expanded format, every access mode of a DF
         * NEVer (clause 11.1.1.4.7.2), not '8B' to an EF.ARR this file system does not have (clause 11.1.1.4.7.3).
         */
        {
            char get[16];
            size_t at = 2u;
            unsigned attributes = 0u;
            unsigned sw = run_hex("00A40004023F00");
            bool expanded = false;

            CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
            snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
            CHECK_EQ_U(run_hex(get), 0x9000u);
            /* out_len counts the status word behind the data. */
            CHECK(out_len > 4u && out[0] == 0x62u && out[1] == out_len - 4u);
            while (out_len > 4u && at + 2u <= out_len - 2u && at + 2u + out[at + 1u] <= out_len - 2u) {
                if (out[at] == 0x8Bu || out[at] == 0x8Cu || out[at] == 0xABu) {
                    attributes++;
                    expanded = out[at] == 0xABu && out[at + 1u] == 5u && memcmp(&out[at + 2u], "\x80\x01\x7F\x97\x00", 5u) == 0;
                }
                at += 2u + out[at + 1u];
            }
            CHECK(at == out_len - 2u);
            CHECK_EQ_U(attributes, 1u);
            CHECK(expanded);
        }
        CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x6A82u);
        CHECK_EQ_U(run_hex("00A4040C07A0000000871002"), 0x6A82u);
        /* The selection's 'E1' has no bit set: no IPAe, no enabled profile. '84' is 18 octets, 'A5' 6, 'E0' 7, 'E1' 5: 36. */
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6126u);
        CHECK_EQ_U(run_hex("00C0000026"), 0x9000u);
        CHECK(data_is("6F24" "8410" ISD_R "A504" "9F6501FF" "E005" "8203020700" "E103" "800100"));
        /*
         * The card's seed is the platform's: with no profile enabled the card makes random numbers still, from the
         * seed the session before left, and replaces it.
         */
        {
            uint8_t seed_before[32];
            uint8_t seed_after[32];

            CHECK(test_stored_seed(seed_before));
            CHECK_EQ_U(run_hex("0084000010"), 0x9000u);
            CHECK_EQ_U(out_len, 18u);
            CHECK(test_stored_seed(seed_after) && memcmp(seed_before, seed_after, sizeof(seed_after)) != 0);
        }
        /* The profile is listed still, disabled; the default file system is no profile and is not listed. */
        CHECK_EQ_U(run_hex("80E29100" "03" "BF2D00"), 0x612Cu);
        CHECK_EQ_U(run_hex("00C000002C"), 0x9000u);
        CHECK(data_is("BF2D29" "A027" "E325" "5A0A" "98880221436587092 1F3" "4F10" "A0000005591010FFFFFFFF8900001000" "9F700100" "950102"));
        /* The eUICC's own data does not depend on a profile. */
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6115u);
        CHECK_EQ_U(run_hex("00C0000015"), 0x9000u);
        CHECK(data_is("BF3E12" "5A10" TEST_EID));
        /* What a function writes is kept: the command is a transaction here too. */
        CHECK_EQ_U(run_hex("80E29100" "0A" "BF3F07" "8005" "612E622E63"), 0x6106u);
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6126u);
        CHECK_EQ_U(run_hex("80E29100" "03" "BF3C00"), 0x610Cu);
        CHECK_EQ_U(run_hex("00C000000C"), 0x9000u);
        CHECK(data_is("BF3C09" "8005" "612E622E63" "8100"));
        /* The card's random numbers: from the default file system's seed, another eight octets each time and after a power cycle. */
        CHECK_EQ_U(run_hex("0084000008"), 0x9000u);
        CHECK_EQ_U(out_len, 10u);
        memcpy(first, out, 8u);
        CHECK_EQ_U(run_hex("0084000008"), 0x9000u);
        CHECK(memcmp(first, out, 8u) != 0);
        CHECK(power_cycle());
        CHECK_EQ_U(run_hex("0084000008"), 0x9000u);
        CHECK(memcmp(first, out, 8u) != 0);
        /* The generator lives in the crypto library's arena, which the next test may start anew: it ends with the card session. */
        urdos_card_power_off(&card);
    }
}

/*
 * A299, register page UX-90: ES10 takes no extended length. The ISD-R's FCI gives '9F65' 'FF', a
 * command's data field of at most 255 octets (core/src/isdr.c fci, GP Card Specification v2.4 Table
 * 11-82), and the card answers '67 00' to every command of extended length before the ISD-R sees it
 * (core/src/card.c dispatch: an Lc of '00' followed by more octets, and a length that is not 5 + Lc
 * or 6 + Lc): 256 octets in a STORE DATA of case 3E, the EID's request of six octets in case 3E and
 * in case 4E, with nothing kept of them. The largest short block, 255 octets, is taken.
 */
static void test_no_extended_length(void)
{
    uint8_t apdu[7u + 256u + 2u];
    unsigned b;

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        fresh_on(test_stored_backing(b), 0u);
        CHECK_EQ_U(run_hex(DECLARE_BOTH), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
        /* Case 3E with 256 octets: '80 E2 91 00', Lc '00 01 00'. */
        memcpy(apdu, "\x80\xE2\x91\x00\x00\x01\x00", 7u);
        memset(&apdu[7], 0xA5, 256u);
        CHECK_EQ_U(run(apdu, 7u + 256u), 0x6700u);
        CHECK(!card.isdr.collecting && card.isdr.request_len == 0u);
        /* A first block of case 3E: nothing put together. */
        apdu[2] = 0x11u;
        CHECK_EQ_U(run(apdu, 7u + 256u), 0x6700u);
        CHECK(!card.isdr.collecting && card.isdr.request_len == 0u);
        /* GetEID's six octets with an extended Lc, without and with an extended Le ('00 00'). */
        CHECK_EQ_U(run_hex("80E29100" "000006" GET_EID), 0x6700u);
        CHECK_EQ_U(run_hex("80E29100" "000006" GET_EID "0000"), 0x6700u);
        /* The same request as a short command is answered: the refusal is the length's alone. */
        CHECK_EQ_U(run_hex("80E29100" "06" GET_EID), 0x6115u);
        /* The largest short data field, 255 octets, as a first block: taken and kept. */
        memcpy(apdu, "\x80\xE2\x11\x00\xFF", 5u);
        memset(&apdu[5], 0xA5, 255u);
        CHECK_EQ_U(run(apdu, 5u + 255u), 0x9000u);
        CHECK(card.isdr.collecting && card.isdr.request_len == 255u);
    }
}

void test_isdr(void)
{
    test_no_extended_length();
    test_gate_table();
    test_long_response();
    test_selection();
    test_get_data();
    test_store_data();
    test_functions();
    test_no_profile();
}
