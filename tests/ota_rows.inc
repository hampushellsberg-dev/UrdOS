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

/* Written by tools/ota_tables.py inc from its files in tools/data/; do not edit. */
#define OTA_STATUS_ROWS(X) \
    X(0x00u, 0x00u, "PoR OK.", "TS 102 225 v19 Table 5") \
    X(0x01u, 0x01u, "RC/CC/DS failed.", "TS 102 225 v19 Table 5") \
    X(0x02u, 0x02u, "CNTR low.", "TS 102 225 v19 Table 5") \
    X(0x03u, 0x03u, "CNTR high.", "TS 102 225 v19 Table 5") \
    X(0x04u, 0x04u, "CNTR Blocked.", "TS 102 225 v19 Table 5") \
    X(0x05u, 0x05u, "Ciphering error.", "TS 102 225 v19 Table 5") \
    X(0x06u, 0x06u, "Unidentified security error. This code is for the case where the Receiving Entity cannot correctly interpret the Command Header and the Response Packet is sent unciphered with no RC/CC/DS.", "TS 102 225 v19 Table 5") \
    X(0x07u, 0x07u, "Insufficient memory to process incoming message.", "TS 102 225 v19 Table 5") \
    X(0x08u, 0x08u, "This status code \"more time\" should be used if the Receiving Entity/Application needs more time to process the Command Packet due to timing constraints. In this case a later Response Packet should be returned to the Sending Entity once processing has been completed.", "TS 102 225 v19 Table 5") \
    X(0x09u, 0x09u, "TAR Unknown.", "TS 102 225 v19 Table 5") \
    X(0x0Au, 0x0Au, "Insufficient security level.", "TS 102 225 v19 Table 5") \
    X(0x0Bu, 0x0Bu, "Actual response data to be sent using SMS-SUBMIT. See clause 4.4.", "TS 31.115 v19 clause 7") \
    X(0x0Cu, 0x0Cu, "Actual response data to be sent using a ProcessUnstructuredSS-Request invoke component (i.e. using Send USSD proactive command). See clause 6.3", "TS 31.115 v19 clause 7") \
    X(0x0Du, 0xBFu, "Reserved for future use.", "TS 102 225 v19 Table 5") \
    X(0xC0u, 0xFEu, "Reserved for proprietary use.", "TS 102 225 v19 Table 5") \
    X(0xFFu, 0xFFu, "Reserved for future use.", "TS 102 225 v19 Table 5") \

#define OTA_MSL_PARAMETER_ROWS(X) \
    X(0x00u, 0x00u, "RFU", "RFU", "N/A") \
    X(0x01u, 0x01u, "Minimum SPI1", "Optional", "1") \
    X(0x02u, 0x7Fu, "RFU", "RFU", "N/A") \
    X(0x80u, 0xFEu, "Reserved for Proprietary Mechanisms", "Optional", "N/A") \
    X(0xFFu, 0xFFu, "RFU", "RFU", "N/A") \

#define OTA_ACCESS_DOMAIN_ROWS(X) \
    X(0x00u, 0x00u, "Full access to the File System", "Mandatory", "0") \
    X(0x01u, 0x01u, "Reserved (for APDU access mechanism)", "-", "-") \
    X(0x02u, 0x02u, "UICC access mechanism", "Mandatory", "3") \
    X(0x03u, 0x7Fu, "RFU", "RFU", "RFU") \
    X(0x80u, 0xFEu, "Proprietary mechanism", "-", "-") \
    X(0xFFu, 0xFFu, "No access to the File System", "Mandatory", "0") \

#define OTA_KEY_TYPE_ROWS(X) \
    X(0x00u, 0x7Fu, "Reserved for private use") \
    X(0x80u, 0x80u, "DES - mode (ECB/CBC) implicitly known (DEPRECATED)") \
    X(0x81u, 0x81u, "Reserved for historical reasons") \
    X(0x82u, 0x82u, "Reserved for historical reasons") \
    X(0x83u, 0x83u, "Reserved for historical reasons") \
    X(0x84u, 0x84u, "Reserved for historical reasons") \
    X(0x85u, 0x85u, "Pre-Shared Key for Transport Layer Security") \
    X(0x86u, 0x87u, "RFU (symmetric algorithms)") \
    X(0x88u, 0x88u, "AES (16, 24, or 32-byte keys)") \
    X(0x89u, 0x89u, "SM4 (16 byte key)") \
    X(0x8Au, 0x8Fu, "RFU (symmetric algorithms)") \
    X(0x90u, 0x90u, "Reserved for historical reasons") \
    X(0x91u, 0x91u, "Reserved for historical reasons") \
    X(0x92u, 0x9Fu, "RFU (symmetric algorithms)") \
    X(0xA0u, 0xA0u, "RSA Public Key - public exponent e component (clear text)") \
    X(0xA1u, 0xA1u, "RSA Public Key - modulus N component (clear text)") \
    X(0xA2u, 0xA2u, "RSA Private Key - modulus N component") \
    X(0xA3u, 0xA3u, "RSA Private Key - private exponent d component") \
    X(0xA4u, 0xA4u, "RSA Private Key - Chinese Remainder P component") \
    X(0xA5u, 0xA5u, "RSA Private Key - Chinese Remainder Q component") \
    X(0xA6u, 0xA6u, "RSA Private Key - Chinese Remainder PQ component ( q-1 mod p )") \
    X(0xA7u, 0xA7u, "RSA Private Key - Chinese Remainder DP1 component ( d mod (p-1) )") \
    X(0xA8u, 0xA8u, "RSA Private Key - Chinese Remainder DQ1 component ( d mod (q-1) )") \
    X(0xA9u, 0xAFu, "RFU (asymmetric algorithms)") \
    X(0xB0u, 0xB0u, "ECC public key") \
    X(0xB1u, 0xB1u, "ECC private key") \
    X(0xB2u, 0xB2u, "ECC field parameter P (field specification)") \
    X(0xB3u, 0xB3u, "ECC field parameter A (first coefficient)") \
    X(0xB4u, 0xB4u, "ECC field parameter B (second coefficient)") \
    X(0xB5u, 0xB5u, "ECC field parameter G (generator)") \
    X(0xB6u, 0xB6u, "ECC field parameter N (order of generator)") \
    X(0xB7u, 0xB7u, "ECC field parameter k (cofactor of order of generator)") \
    X(0xB8u, 0xB8u, "SM2 public key") \
    X(0xB9u, 0xB9u, "SM2 private key") \
    X(0xBAu, 0xEFu, "RFU (asymmetric algorithms)") \
    X(0xF0u, 0xF0u, "ECC key parameters reference") \
    X(0xF1u, 0xFEu, "RFU (asymmetric algorithms)") \
    X(0xFFu, 0xFFu, "Extended format (usage defined for specific APDU commands; e.g. PUT KEY)") \

#define OTA_KEY_REFERENCE_ROWS(X) \
    X(0x01u, 0x01u, "PIN Appl 1") \
    X(0x02u, 0x02u, "PIN Appl 2") \
    X(0x03u, 0x03u, "PIN Appl 3") \
    X(0x04u, 0x04u, "PIN Appl 4") \
    X(0x05u, 0x05u, "PIN Appl 5") \
    X(0x06u, 0x06u, "PIN Appl 6") \
    X(0x07u, 0x07u, "PIN Appl 7") \
    X(0x08u, 0x08u, "PIN Appl 8") \
    X(0x09u, 0x09u, "RFU") \
    X(0x0Au, 0x0Au, "ADM1") \
    X(0x0Bu, 0x0Bu, "ADM2") \
    X(0x0Cu, 0x0Cu, "ADM3") \
    X(0x0Du, 0x0Du, "ADM4") \
    X(0x0Eu, 0x0Eu, "ADM5") \
    X(0x11u, 0x11u, "PIN Universal PIN") \
    X(0x12u, 0x1Eu, "RFU (Global)") \
    X(0x81u, 0x81u, "Second PIN Appl 1") \
    X(0x82u, 0x82u, "Second PIN Appl 2") \
    X(0x83u, 0x83u, "Second PIN Appl 3") \
    X(0x84u, 0x84u, "Second PIN Appl 4") \
    X(0x85u, 0x85u, "Second PIN Appl 5") \
    X(0x86u, 0x86u, "Second PIN Appl 6") \
    X(0x87u, 0x87u, "Second PIN Appl 7") \
    X(0x88u, 0x88u, "Second PIN Appl 8") \
    X(0x89u, 0x89u, "RFU") \
    X(0x8Au, 0x8Au, "ADM6") \
    X(0x8Bu, 0x8Bu, "ADM7") \
    X(0x8Cu, 0x8Cu, "ADM8") \
    X(0x8Du, 0x8Du, "ADM9") \
    X(0x8Eu, 0x8Eu, "ADM10") \
    X(0x90u, 0x9Eu, "RFU (Local)") \

#define OTA_RFM_COMMAND_ROWS(X) \
    X("SELECT", "M") \
    X("UPDATE BINARY", "M") \
    X("UPDATE RECORD", "M") \
    X("SEARCH RECORD", "M") \
    X("INCREASE", "M") \
    X("VERIFY PIN", "O") \
    X("CHANGE PIN", "O") \
    X("DISABLE PIN", "O") \
    X("ENABLE PIN", "O") \
    X("UNBLOCK PIN", "O") \
    X("DEACTIVATE FILE", "M") \
    X("ACTIVATE FILE", "M") \
    X("READ BINARY", "M") \
    X("READ RECORD", "M") \
    X("CREATE FILE", "M") \
    X("DELETE FILE", "M") \
    X("RESIZE FILE", "M") \
    X("SET DATA", "C") \
    X("RETRIEVE DATA", "C") \

#define OTA_RFM_TAR_ROWS(X) \
    X(0xB00000u, 0xB00000u, "UICC Shared File System", "compact") \
    X(0xB00002u, 0xB0000Fu, "UICC Shared File System", "compact") \
    X(0xB00010u, 0xB0001Fu, "SIM File System", "compact") \
    X(0xB00001u, 0xB00001u, "ADF", "compact") \
    X(0xB00020u, 0xB0011Fu, "ADF", "compact") \
    X(0xB00120u, 0xB0012Fu, "UICC Shared File System", "expanded or automatic") \
    X(0xB00130u, 0xB0013Fu, "SIM File System", "expanded or automatic") \
    X(0xB00140u, 0xB001FFu, "ADF", "expanded or automatic") \
    X(0xB00200u, 0xB0FFFFu, "RFU", "RFU") \

