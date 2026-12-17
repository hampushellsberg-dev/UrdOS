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
 * UrdOS: the eUICC's notifications and its one sequence number.
 *
 * SGP.22 v2.7 clause 3.5: a Notification has a sequence number, the operation, the recipient address, the ICCID and the
 * eUICC's signature; "There SHALL be a single Sequence Number counter per eUICC, which SHALL be used across all
 * Profiles and for both types of Notifications. Neither an eUICC Memory Reset nor eUICC reset SHALL affect this
 * Sequence Number"; for each entry of a profile's notificationConfigurationInfo that names an operation, "When the
 * Profile Management Operation indicated in the Notification Configuration Information is successfully performed, the
 * eUICC SHALL generate and store a Notification". Clause 5.7.10: the signature is made with SK.EUICC.ECDSA over the
 * NotificationMetadata in DER, with "credentials related to the euiccCiPKIdToBeUsed parameter received from the SM-DP+
 * during the Profile Download", which is the curve the profile's metadata names (urdos/metadata.h). The three
 * functions of the LPA and the IPA: ListNotification (clause 5.7.9), RetrieveNotificationsList (clause 5.7.10 and SGP.32
 * v1.3 clause 5.9.11), RemoveNotificationFromList (clause 5.7.11 and SGP.32 v1.3 clause 5.9.12).
 *
 * One file of the platform's file system (URDOS_PLATFORM_FILE_NOTIFICATIONS), never removed once made, because its
 * header holds the counter: version, an octet 'FF', the last sequence number spent (4), the number of records (2). Then
 * the records in the order their numbers were spent, each a head of URDOS_NOTIFY_RECORD_HEAD octets (kind, sequence
 * number (4), event, curve, the length of the body (2)) and its body:
 *
 *   URDOS_NOTIFY_OTHER                 the NotificationMetadata in DER, then the signature over it (64 octets, R || S)
 *   URDOS_NOTIFY_INSTALLATION_RESULT   the NotificationMetadata in DER, then the ProfileInstallationResult 'BF37' whole
 *   URDOS_NOTIFY_PACKAGE_RESULT        the EuiccPackageResult 'BF51' whole (SGP.32 v1.3 clause 5.9.11)
 *
 * "The eUICC SHALL manage the storage of these two types of Notification separately" (clause 3.5): the Other
 * Notifications have URDOS_NOTIFY_OTHER_MAX places, the results URDOS_NOTIFY_RESULTS_MAX of their own, and making room
 * for one never takes the other's. A result is kept by urdos_notify_keep; this module does not make one.
 *
 * Every change is made inside the platform's transaction: a record and the number it spent are written together, so a
 * power cut leaves both or neither, and a number is never spent twice.
 */
#ifndef URDOS_NOTIFY_H
#define URDOS_NOTIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/platform.h"
#include "urdos/sw.h"

#define URDOS_NOTIFY_VERSION 1u
#define URDOS_NOTIFY_HEADER 8u
#define URDOS_NOTIFY_RECORD_HEAD 9u

/*
 * URDOS_NOTIFY_RPM_RESULT: a signed Load RPM Package Result 'BF44' whole (SGP.22 v3.1
 * clause 2.10.2), kept with the results until the LPA removes it; no list of SGP.22 v2.7 or
 * SGP.32 v1.3 carries it, so ListNotification and RetrieveNotificationsList pass it over.
 */
enum { URDOS_NOTIFY_OTHER = 1, URDOS_NOTIFY_INSTALLATION_RESULT = 2, URDOS_NOTIFY_PACKAGE_RESULT = 3, URDOS_NOTIFY_RPM_RESULT = 4 };

/*
 * The places, the card's own (no page bounds them): sixteen Other Notifications, so that every profile of the eight a registry
 * has can leave two (an enable and the implicit disable of clause 3.5) before the oldest goes; four results.
 */
#define URDOS_NOTIFY_OTHER_MAX 16u
#define URDOS_NOTIFY_RESULTS_MAX 4u
#define URDOS_NOTIFY_RECORDS_MAX (URDOS_NOTIFY_OTHER_MAX + URDOS_NOTIFY_RESULTS_MAX)
/*
 * NotificationMetadata at its largest: 'BF2F' and a length of two octets (5), seqNumber '80 05 00 FF FF FF FF' (7),
 * profileManagementOperation '81 02 04 10' (4), the address '0C 81 FF' and 255 octets (258), the ICCID '5A 0A' and
 * ten (12).
 */
#define URDOS_NOTIFY_METADATA_MAX 286u
#define URDOS_NOTIFY_SIGNATURE_LEN 64u
#define URDOS_NOTIFY_OTHER_RECORD_MAX (URDOS_NOTIFY_RECORD_HEAD + URDOS_NOTIFY_METADATA_MAX + URDOS_NOTIFY_SIGNATURE_LEN)
/* The file with every place of an Other Notification taken at its largest. */
#define URDOS_NOTIFY_OTHERS_MOST (URDOS_NOTIFY_HEADER + URDOS_NOTIFY_OTHER_MAX * URDOS_NOTIFY_OTHER_RECORD_MAX)

typedef enum {
    URDOS_NOTIFY_OK = 0,
    URDOS_NOTIFY_FULL,      /* no room even with every Other Notification gone, or a result's places taken: nothing of this one was written */
    URDOS_NOTIFY_SPENT,     /* the counter is at 2^32 - 1: no number is left, and none is used again */
    URDOS_NOTIFY_IDENTITY,  /* the eUICC lacks what it signs with: the key of the curve, or any CI to say which curve */
    URDOS_NOTIFY_STORAGE,   /* the storage refused, or the store is not one this code wrote: the transaction is doomed where it was written */
    URDOS_NOTIFY_PARAMETER  /* no profile in the slot, an event the type does not name, no transaction, too little scratch */
} urdos_notify_result;

/*
 * The notifications of `event` (URDOS_ES10_EVENT_*) for the profile of `slot`, which still has its registry record and
 * its metadata: for each entry of its notificationConfigurationInfo whose operation names the event, a
 * NotificationMetadata with the next sequence number, its address and the profile's ICCID, signed, stored. `scratch`
 * holds the configuration while it is read (URDOS_METADATA_NOTIFICATIONS_MAX and, for a profile whose metadata names
 * no curve, the CI records after it). The blinding source is urdos_rsp_sign's. `made` counts what was stored, also
 * when the answer is no success: the entries before the one that failed are stored, and the caller who wants all or
 * none aborts the transaction. A profile with no configuration, or none for the event, makes nothing and is OK.
 */
urdos_notify_result urdos_notify_generate(urdos_platform *platform, uint16_t slot, uint8_t event, uint8_t *scratch, size_t cap,
                                          urdos_bytes_source *blind, void *blind_context, unsigned *made);

/*
 * As urdos_notify_generate, and then one more of `event` to `last` (SGP.22 v3.1 clause 5.7.27, the Delete Notification
 * for Device Change "as the last Notification"): an entry of the configuration with that same address is not made in
 * its place, so the address has its notification once, the last. URDOS_NOTIFY_PARAMETER for no address.
 */
urdos_notify_result urdos_notify_generate_last(urdos_platform *platform, uint16_t slot, uint8_t event, const uint8_t *last, uint32_t last_len,
                                               uint8_t *scratch, size_t cap, urdos_bytes_source *blind, void *blind_context, unsigned *made_count);

/* The next sequence number spent for a record made elsewhere (a ProfileInstallationResult, an eUICC Package Result). Inside the transaction. */
urdos_notify_result urdos_notify_take_sequence(urdos_platform *platform, uint32_t *seq);

/*
 * A result kept (URDOS_NOTIFY_INSTALLATION_RESULT or URDOS_NOTIFY_PACKAGE_RESULT) under a number from
 * urdos_notify_take_sequence, the body as the table above has it. FULL when the results' places are taken or the
 * platform has no room: no Other Notification is given up for it. Inside the transaction.
 */
urdos_notify_result urdos_notify_keep(urdos_platform *platform, uint8_t kind, uint32_t seq, uint8_t event, const uint8_t *body, size_t len);
/*
 * The same, room made first: while it does not fit, the record of the lowest sequence number goes, whatever its kind
 * (SGP.32 v1.3 clause 2.11.2.1, page 40: "the eUICC SHALL delete one or more of the previously stored signed eUICC Package
 * Results and Pending Notifications in order of their sequence number, beginning with the lowest"; a Pending Notification
 * is a ProfileInstallationResult or an Other Notification, SGP.22 v2.7's PendingNotification). FULL once nothing is left
 * to give up: the caller then returns the result without storing it, as the clause has it. Inside the transaction.
 */
urdos_notify_result urdos_notify_keep_result(urdos_platform *platform, uint8_t kind, uint32_t seq, uint8_t event, const uint8_t *body, size_t len);

/* What the store holds: the last number spent (0: none yet) and the records of each kind. False for a store that is not one this code wrote. */
typedef struct urdos_notify_census {
    uint32_t last_seq;
    uint16_t records;
    uint16_t others;
    uint16_t results;
    uint32_t size; /* the file's octets; 0 when there is none yet */
} urdos_notify_census;
bool urdos_notify_census_of(const urdos_platform *platform, urdos_notify_census *census);

/*
 * The record with the lowest sequence number above `after` and its kind (URDOS_NOTIFY_*):
 * how the IPAe walks what the store keeps, oldest first (urdos/esipa.h). False when there
 * is none, or for a store that is not one this code wrote.
 */
bool urdos_notify_next(const urdos_platform *platform, uint32_t after, uint32_t *seq, uint8_t *kind);

/* The record of a sequence number removed; false when there is none (or it could not be read). Inside the transaction. */
urdos_notify_result urdos_notify_remove(urdos_platform *platform, uint32_t seq, bool *removed);

/*
 * The three functions on the request's octets, each answering as isdr.c's functions do: '90 00' with the response in `out`, '6A
 * 80' for a request that is not DER or not the type, '6F 00' for an eUICC without the certificates an OtherSignedNotification
 * carries. A list holds the records in the order of their numbers, the lowest first, every one the request names: a list longer
 * than `out` holds refuses the output, and the ISD-R hands it out whole in pieces it makes again (core/src/isdr.c, made_again,
 * for ListNotification too). RetrieveNotificationsList reads the certificates into `scratch`, which may be the request's
 * buffer: the request is read before. A matching notification the response cannot hold at all is answered undefinedError.
 */
urdos_sw urdos_notify_list_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out);
urdos_sw urdos_notify_retrieve_function(urdos_platform *platform, const uint8_t *request, size_t request_len, uint8_t *scratch, size_t cap,
                                        urdos_der_out *out);
urdos_sw urdos_notify_remove_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out);

/* The same in the shape of isdr.c's functions, for its dispatch by tag: 'BF28', 'BF2B', 'BF30'. */
urdos_sw urdos_isdr_list_notification(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_isdr_retrieve_notifications(urdos_card *card, size_t request_len, urdos_der_out *out);
urdos_sw urdos_isdr_remove_notification(urdos_card *card, size_t request_len, urdos_der_out *out);

#endif
