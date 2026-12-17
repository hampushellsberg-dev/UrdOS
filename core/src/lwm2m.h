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
 * UrdOS: the card's part of OMA LightweightM2M (sheet row A119), built to the newest release the card's
 * part allows: OMA-TS-LightweightM2M_Transport-V1_2_2-20240613-A ("Transport" below) clause 5.3.2 and
 * OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A ("Core") Appendices G and H, read beside V1.0.2
 * (2018-02-09) clauses 7.2.2 and Appendices G and H, which say the same where the card is concerned.
 *
 * Two applications, both C code of the build, both found by what the profile holds:
 * - the LwM2M UICC Application (Transport clauses 5.3.2.1.2 and 5.3.2.1.3): the receiving application of secured packets
 *   at TAR 'B2 02 03' (ETSI TS 101 220 v19 Annex D, Table D.1: "OMA DM LWM2M UICC Application"). A CoAP request in a
 *   Command Packet is held for the LwM2M Client, which takes it with GET DATA; a CoAP message the client hands in with
 *   STORE DATA goes out as a Command Packet in SEND SHORT MESSAGE. Its key sets and counters are those of the profile's
 *   supplementary security domain at that TAR (TCA v3.4.1 clause 8.6.5, core/src/rfm.c urdos_rfm_domain_receiver_find):
 *   with no such domain the card has no LwM2M UICC Application.
 * - the OMA-LwM2M Bootstrap application (Core Appendix H): an ADF of the profile named A00000041200020000000000,
 *   whose files are reached only inside an SCP03 session at level '33' (GlobalPlatform Card Specification v2.3
 *   Amendment D v1.1.2) opened with the application's key set of that domain: an SCP03 key set whose keys have
 *   the Key Access Condition '02' (GPCS v2.4 Table 11-19), which the domain itself never opens a session with
 *   (the device holds these keys, and they reach the application's files and nothing of the domain's).
 * GET DATA and STORE DATA of the first are taken on an ADF of the profile whose name starts with the OMA RID
 * and the LwM2M application code, 'A0 00 00 04 12 00 02' (Core Appendix H: "the OMA RID code (0xA000000412),
 * and the OMA PIX code containing the LwM2M Application code (0x0002) and a specific code used by the
 * application"): the Bootstrap application's ADF, and an ADF the image names with another specific code.
 *
 * What the pages leave open is UrdOS's choice: the tag "TBD" is '05' for both, a packet
 * that fails a security check at 'B2 02 03' gets no Response Packet, one CoAP request
 * is held at a time and a further one is answered '93 00' until the client took it.
 */
#ifndef URDOS_LWM2M_H
#define URDOS_LWM2M_H

#include <stdbool.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/rfm.h"
#include "urdos/scp03.h"

/* ETSI TS 101 220 v19 Annex D, Table D.1: the TAR of the LwM2M UICC Application. */
#define URDOS_LWM2M_TAR0 0xB2u
#define URDOS_LWM2M_TAR1 0x02u
#define URDOS_LWM2M_TAR2 0x03u
/* Core Appendix H: 'A0 00 00 04 12' the OMA RID, '00 02' the LwM2M application code, then the application's own code. */
#define URDOS_LWM2M_PREFIX_LEN 7u
#define URDOS_LWM2M_BOOTSTRAP_AID_LEN 12u
/*
 * Transport clause 5.3.2.1.3: the Secured Data "MUST be coded as a BER-TLV, the Tag (TBD : e.g. 0x05) will indicate the
 * type (e.g. CoAP type)", and clause 5.3.2.1.2's CoAP_TAG of data_rcv, which neither release defines: '05' for both,
 * the page's example (LW-D2).
 */
#define URDOS_LWM2M_COAP_TAG 0x05u
/*
 * The SPI of a Command Packet the card sends (Transport clause 5.3.2.1.3; TS 102 225 v19 clause 5.1.1): SPI1 CC '10',
 * ciphering, counter "process if and only if counter value is higher" '10'; SPI2 no Proof of Receipt (LW-D6). KIc and KID
 * '2' in their low nibble: AES, CBC for the KIc and CMAC for the KID (clauses 5.1.2, 5.1.3.1).
 */
#define URDOS_LWM2M_SPI1 0x16u
#define URDOS_LWM2M_SPI2 0x00u
#define URDOS_LWM2M_AES 0x02u
/*
 * The minimum security level of the receiver (TS 102 226 v19 clause 8.2.1.3.2.4.2, Minimum SPI1): "use of cryptographic
 * checksum", "use of ciphering", "process if and only if counter value is higher" (Transport clause 5.3.2.1.3).
 */
#define URDOS_LWM2M_MIN_SPI1 0x16u
/* TS 23.040 v19 clause 9.2.3.9 and Transport clause 5.3.2.1.2: TP-PID "USIM Data Download"; TP-DCS class 2, 8-bit data. */
#define URDOS_LWM2M_PID 0x7Fu
#define URDOS_LWM2M_DCS 0xF6u
/*
 * The domain octet of a card->sessions slot that is the Bootstrap application's SCP03 session, not a domain's: never a
 * domain index (urdos/sd.h URDOS_SD_MAX). The slot is ended where a domain's is (reset, SELECT, MANAGE CHANNEL, a failed
 * commit), by urdos_domain_session_end.
 */
#define URDOS_LWM2M_SESSION 0xFEu
/*
 * The key_domain of that slot: no domain's (the value urdos/rfm.h gives a receiver without keys), so that nothing that
 * asks whose keys opened a session (a token's need, the CASD's confirmation) takes the application's for a domain's.
 */
#define URDOS_LWM2M_NO_KEY_DOMAIN URDOS_RFM_NO_KEY_DOMAIN
/* Amendment D v1.1.2 Table 7-6: the level Core Appendix H asks for, C-DECRYPTION, R-ENCRYPTION, C-MAC and R-MAC. */
#define URDOS_LWM2M_LEVEL (URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION | URDOS_SCP03_R_MAC | URDOS_SCP03_R_ENCRYPTION)

/* The ADF of the channel's selection as an LwM2M application: false for none; `*bootstrap` for the Bootstrap application's. */
bool urdos_lwm2m_application(const urdos_card *card, const urdos_selection *sel, bool *bootstrap);

/* Whether an ADF is an LwM2M application (its name under the OMA RID and the LwM2M code); `*bootstrap` for the Bootstrap one. */
bool urdos_lwm2m_adf(const urdos_card *card, urdos_node adf, bool *bootstrap);

/* Whether the channel of `sel` has the Bootstrap application, whose commands go through its SCP03 session (core/src/card.c). */
bool urdos_lwm2m_secured(const urdos_card *card, const urdos_selection *sel);

/*
 * The LwM2M UICC Application as the receiver of a packet at `tar` (core/src/ota.c, after the RFM instances and before the
 * domains at their TARs): the profile's domain at 'B2 02 03' with its key sets, its minimum security level raised to
 * URDOS_LWM2M_MIN_SPI1, silent on a security error, busy while a request waits. False at any other TAR or with none.
 */
bool urdos_lwm2m_receiver_find(urdos_card *card, const uint8_t tar[3], urdos_rfm_receiver *out);

/*
 * For core/src/ota.c: whether a receiver is the LwM2M UICC Application, whose packets that fail the minimum security
 * level or the counter are discarded with no Response Packet (Transport V1.2.2 clause 5.3.2, LW-D3; every other receiver
 * keeps TS 102 225 v19 clause 4.1 rule 3), and whether it takes no new message now: an authenticated packet is then
 * answered '93 00' before its counter is checked, and the sender tries again (LW-D4).
 */
bool urdos_lwm2m_silent(const urdos_ota_receiver *receiver);
bool urdos_lwm2m_busy(const urdos_ota_receiver *receiver, const urdos_card *card);

/* Whether a packet at `tar` would find the LwM2M UICC Application busy: for a concatenated one before its last segment is taken. */
bool urdos_lwm2m_busy_at(const urdos_card *card, const uint8_t tar[3]);

/*
 * A command on a channel whose current application is an LwM2M application (core/src/card.c dispatch): GET DATA, STORE
 * DATA and the Bootstrap application's INITIALIZE UPDATE get their handlers here; `*index` is the row of Table 10.5 the
 * command keeps (STORE DATA and INITIALIZE UPDATE their own, GET DATA URDOS_CMD_COUNT). False: not one of them.
 */
bool urdos_lwm2m_route(urdos_card *card, const urdos_command *cmd, int *index, urdos_cmd_impl *impl);

/*
 * Core Appendix H: the Bootstrap application's files only inside its SCP03 session at level '33'. With the channel's
 * current EF (else its current DF) under the Bootstrap application's ADF, whatever application was selected since, every
 * command of a row of Table 10.5 but those of URDOS_LWM2M_OPEN_COMMANDS is refused unless `scp` (the session the command
 * came through) is the application's own slot, open at that level: '69 82' where Table 10.16 has it for the command, else
 * '69 00' (LW-D7). Commands of no row (index URDOS_CMD_COUNT: its GET DATA, a domain's, an applet's) pass. A command
 * that came through the application's own session while the channel's application is another ends that session and is
 * refused, '69 82' (or '69 00' by the same columns), wherever the current file lies. Inside the
 * session READ BINARY returns at most what one protected response holds (LW-D8). Terminal commands only: remote file
 * management and an applet's FileView reach the files by their own access rules.
 */
urdos_sw urdos_lwm2m_gate(urdos_card *card, int index, urdos_command *cmd, const urdos_scp03 *scp);

/* The commands that pass the gate whatever the session (Table 10.5 rows): the card's, not the application's files'. */
#define URDOS_LWM2M_OPEN_COMMANDS(X) \
    X(SELECT)                        \
    X(STATUS)                        \
    X(GET_RESPONSE)                  \
    X(MANAGE_CHANNEL)                \
    X(TERMINAL_CAPABILITY)           \
    X(TERMINAL_PROFILE)              \
    X(ENVELOPE)                      \
    X(FETCH)                         \
    X(TERMINAL_RESPONSE)             \
    X(INITIALIZE_UPDATE)             \
    X(STORE_DATA)

/* Whether the gate refuses a command of this row with '69 82' (its Table 10.16 column has it) rather than '69 00'. */
bool urdos_lwm2m_refuses_6982(int index);

/* After a command that held, and after one that did not (core/src/ota.c urdos_ota_held, urdos_ota_restore): octets no longer owed are wiped. */
void urdos_lwm2m_held(urdos_card *card);
void urdos_lwm2m_restored(urdos_card *card);

/* The handlers (core/src/lwm2m.c, core/src/lwm2m_boot.c). */
urdos_sw urdos_lwm2m_get_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_lwm2m_store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_lwm2m_initialize_update(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/*
 * The Bootstrap application's key set of `domain` (core/src/lwm2m_boot.c): P1 '00' the lowest SCP03 version '30' to '3F'
 * whose set is the application's, else version P1 when its set is; the version in `*version`. A set is the application's
 * when its three keys are AES of one length and each has the Key Access Condition '02' (urdos_lwm2m_keyset_ours, which
 * also copies them into `keys`); a set any key of which is '00', '01' or anything else is not. False for none.
 */
bool urdos_lwm2m_keyset_ours(const urdos_sd_keyset *set, urdos_scp03_keys *keys);
bool urdos_lwm2m_key_set(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version);

/*
 * The profile's domain at 'B2 02 03' (the LwM2M applications' keys): its index and the receiver urdos_rfm.h makes of it.
 * False for none.
 */
bool urdos_lwm2m_domain(urdos_card *card, urdos_rfm_receiver *out);

#endif
