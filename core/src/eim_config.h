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
 * UrdOS: the eIM configuration as the card keeps it (core/src/eim_config.c), what the rest of the card and the tests
 * may know of it beyond urdos/eim.h.
 *
 * Each Associated eIM has a slot, 0 to URDOS_EIM_CONFIGS_MAX - 1, which is its index for the whole of its life: a
 * deletion frees the slot and moves no other eIM (a package names its eIM by the index). What a slot
 * holds lies in two places of the platform's file system, each inside the caller's transaction:
 *
 *   item EIM_CONFIG ('700C')  the directory: a version octet, then per slot its state, its counterValue and its
 *                             associationToken (EIM_SLOT_OCTETS each). The counter is written by every package
 *                             (SGP.32 v1.3 clause 5.9.1), so it is a few octets and not the entry.
 *   item EIM_TOKEN ('700D')   the association token counter: the last token given, 0 before the first. No function
 *                             removes it (SGP.32 v1.3 clause 2.11.1.1.1: "It SHALL NOT be possible to reset the
 *                             counter by any mechanism (e.g., eUICC Memory Reset)").
 *   file '7400' + slot        the entry's octets (EimConfigurationData's members as stored, EIM_BODY_HEAD then the
 *   or '7410' + slot          strings); an update writes the other of the two and drops the one it replaces, so the
 *                             entry is never written over where it lies. (The items are read and written whole,
 *                             and the module files at an offset, so an entry is never in RAM with another.)
 */
#ifndef URDOS_EIM_CONFIG_H
#define URDOS_EIM_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/eim.h"
#include "urdos/platform.h"

/*
 * The most octets of each member the card stores, each with where it comes from. An entry beyond one of them, or
 * beyond URDOS_EIM_STORED_MAX in all, is insufficientMemory in AddInitialEim and addEim and undefinedError in
 * updateEim, which has no code for memory (clause 2.11.2.1, UpdateEimResult).
 */
/*
 * SGP.32 v1.3 clause 4.3: "The total length of the eimId SHALL not exceed 128 Bytes". The module's SIZE(1..128) counts
 * characters (the codec checks those); the card holds octets, so 129 to 512 octets of 128 characters are refused too.
 */
#define URDOS_EIM_STORED_ID_MAX 128u
/* An FQDN: RFC 1035 clause 2.3.4, "names 255 octets or less". */
#define URDOS_EIM_STORED_FQDN_MAX 255u
/*
 * eimPublicKeyData and trustedPublicKeyDataTls, each stored as the whole alternative it came as ('A0' or 'A1', its length,
 * its content: the PKIX value with its tag replaced, as urdos/eim_codec.h has it), which the TLS policy reads whole
 * (urdos_tls_policy_trust_data): as long as a certificate whole may be in the room the platform gives one (its CERT items).
 */
#define URDOS_EIM_STORED_KEY_MAX 1024u
/* euiccCiPKId: it has to be one of the card's, whose identifiers are 20 octets at most (URDOS_PLATFORM_CI_RECORD). */
#define URDOS_EIM_STORED_CI_MAX 20u
/* eSipaProprietaryProtocolInformation, a VendorSpecificExtension: as urdos/metadata.h bounds the same type (128). */
#define URDOS_EIM_STORED_PROPRIETARY_MAX 128u

/* The directory: the version, then each slot's state (EIM_SLOT_*), counterValue and associationToken, big-endian. */
#define URDOS_EIM_DIRECTORY_VERSION 1u
#define URDOS_EIM_SLOT_OCTETS 9u
#define URDOS_EIM_DIRECTORY (1u + URDOS_EIM_CONFIGS_MAX * URDOS_EIM_SLOT_OCTETS)
#define URDOS_EIM_SLOT_USED 0x01u
#define URDOS_EIM_SLOT_TOKEN 0x02u /* an associationToken is configured */
#define URDOS_EIM_SLOT_OTHER 0x04u /* the entry's octets are in the second of its two files */

/*
 * The entry's octets: version, eimIdType, eimSupportedProtocol, flags (EIM_BODY_*), the kind of eimPublicKeyData and
 * of trustedPublicKeyDataTls (urdos_eim_key_kind), then the lengths of the six strings, two octets each, in the order
 * eimId, eimFqdn, eimPublicKeyData, trustedPublicKeyDataTls, euiccCiPKId, eSipaProprietaryProtocolInformation; then
 * the strings in that order.
 */
#define URDOS_EIM_BODY_VERSION 1u
#define URDOS_EIM_BODY_HEAD 18u
#define URDOS_EIM_BODY_FQDN 0x01u        /* eimFqdn is there (it may be empty) */
#define URDOS_EIM_BODY_INDIRECT 0x02u    /* indirectProfileDownload */
#define URDOS_EIM_BODY_PROPRIETARY 0x04u /* eSipaProprietaryProtocolInformation is there (it may be empty) */

/*
 * The heads around one entry's strings in GetEimConfigurationData at the most (clause 5.9.18): the SEQUENCE (4), eimId
 * (3), eimFqdn (3), eimIdType (3), associationToken (7), the two keys' members (4 each; their alternatives' heads are
 * among the stored octets), eimSupportedProtocol (4), euiccCiPKId (2), indirectProfileDownload (2), the proprietary
 * member (3); and the response's two (BF55 5, [0] 4). URDOS_EIM_STORED_MAX is what is left of the ISD-R's response for the strings, so the
 * largest entry is answered whole (URDOS_ISDR_RESPONSE_MAX; core/src/isdr.c makes a longer list again a window at a
 * time).
 */
#define URDOS_EIM_ANSWER_HEADS 48u

/* urdos_eim_config_any (resetEimResult, clause 5.9.5) is urdos/eim.h's. */
/*
 * The whole alternative of eimPublicKeyData or trustedPublicKeyDataTls (kind URDOS_EIM_KEY_PUBLIC or _CERTIFICATE)
 * whose content is `content`, as the codec and urdos_eim_config_read hand the content out: the alternative's tag and
 * length lie right before it in the same buffer. False: they do not. (Until the codec hands out the whole member.)
 */
bool urdos_eim_config_alternative(const urdos_eim_octets *content, uint8_t kind, urdos_eim_octets *whole);
/* The association token counter as stored: the last token given, 0 before the first. */
uint32_t urdos_eim_token_counter(const urdos_platform *platform);

#endif
