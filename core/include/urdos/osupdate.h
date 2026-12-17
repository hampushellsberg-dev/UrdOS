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
 * UrdOS: the eUICC OS Update (SGP.22 v2.7 clause 2.4.13; SGP.32 v1.3 clause 2.4.13 takes it as SGP.22 has it).
 *
 * "An eUICC SHOULD support a mechanism for eUICC OS Update. If such a mechanism is supported, it SHALL be
 * secure." The process "and mechanisms ... are Device manufacturer and EUM implementation-specific", and the
 * mechanism "SHALL fulfil the requirements defined in SGP.21 [4]" (SGP.22 v2.7 clause 2.4.13): SGP.21 v3.1
 * clause 4.15 Table 39 (OSUpd1 to OSUpd3) and clause 4.15.1 Table 40 (INFOOS1 to INFOOS5); the library has
 * SGP.21 v3.1, not the V2.7 that SGP.22 v2.7 cites as [4]. What "secure" asks is read from the protection
 * profile's OS Update module, SGP.25 v2.1 Annex A (the objectives O.SECURE_LOAD_ACODE, O.SECURE_AC_ACTIVATION,
 * O.TOE_IDENTIFICATION, O.AUTH-LOAD-UPDATE-IMAGE and O.CONFID-UPDATE-IMAGE.LOAD). The format below and the
 * commands of core/src/osupdate_load.c are UrdOS's own: no document in the library defines either.
 *
 * Three parts, each its own file:
 * - core/src/osupdate.c: an image, read and checked through a read function: the header's fields, the signature of
 *   the manufacturer over the header, the payload against the hash the header signs, the rollback version against a
 *   floor. The same function is the boot code's check and the loader's.
 * - core/src/osupdate_boot.c: the boot code's part, before anything else runs: a firmware region of two slots, the
 *   one that runs (exec) and the one an update is staged in (stage), and a record kept twice. An update is activated
 *   by copying the staged image over the running one and writing the record; every step can be cut by a power cut and
 *   is done again at the next start, and an image that does not pass the check is never run.
 * - core/src/osupdate_load.c: the running card's part: the OS update application (ESosup, SGP.21 v3.1 clause 4.2.21),
 *   which takes an image in STORE DATA blocks into the stage slot, checks it whole and arms it, and answers the status
 *   of the last update (OSUpd3) and the identification of the running image (O.TOE_IDENTIFICATION) in GET DATA.
 *
 * Who holds the keys (the decisions): the boot code, as constants of its own
 * build; nothing the store, a profile or a remote management session can write.
 */
#ifndef URDOS_OSUPDATE_H
#define URDOS_OSUPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/platform.h"
#include "urdos/pq.h"
#include "urdos/rsp_pki.h"
#include "urdos/store.h"

/*
 * The header, 128 octets, big-endian, the first 64 signed:
 *    0   8  magic "URDOS-OS"
 *    8   1  format, 1
 *    9   1  target, urdos_osu_target: the board the image is made for ("The Loader shall forbid the loading of an
 *           Additional Code not intended to be assembled with the Initial TOE", SGP.25 v2.1 Annex A.3.1)
 *   10   1  the index of the trusted key that signs it
 *   11   1  flags: 0, URDOS_OSU_FLAG_RETAIN, or one order flag (URDOS_OSU_ORDER_ROWS); every other value is refused
 *   12   1  the impact on the eUICC services, urdos_osu_impact (INFOOS4)
 *   13   1  the eUICC reboots needed during or after the update, a count (INFOOS5)
 *   14   3  the version of SGP.22 the eUICC supports after the update, major minor revision (INFOOS3)
 *   17   3  the OS version, major minor revision: euiccFirmwareVer of EUICCInfo2 (SGP.22 v2.7 clause 5.7.8)
 *   20   4  the IIN of the EUM providing the update, "the first 8 digits of the EID identifying the EUM" (SGP.22 v2.7
 *           page 11) as the EID holds them, 4 octets of BCD (INFOOS2)
 *   24   4  the rollback version
 *   28   4  the payload's length
 *   32  32  SHA-256 of the payload
 *   64  64  the signature, ECDSA with SHA-256 over octets 0 to 63 on NIST P-256, R || S (urdos/rsp_pki.h)
 * The payload follows it in an image file. In a slot of the firmware region the header has an erase unit to itself and
 * the payload starts at the next, so that a payload linked to run where it lies starts aligned (ports/pico2/osboot.h).
 */
#define URDOS_OSU_MAGIC_LEN 8u
#define URDOS_OSU_FORMAT_VERSION 1u
/*
 * The hybrid format, 2. The header is the same 128 octets, its format octet 2, and the payload is followed by a
 * trailer: the ML-DSA parameter set (urdos/pq.h URDOS_MLDSA_*, 1 octet), the signer's ML-DSA public key, and its
 * ML-DSA signature (FIPS 204 ML-DSA.Sign, Algorithm 2, deterministic) over the same 64 signed octets the ECDSA
 * signature covers, with the context string URDOS_OSU_PQ_CONTEXT. An image of format 2 runs only when both
 * signatures verify; a boot code that holds ML-DSA keys (urdos_osu_trust.pq) takes format 2 alone, one without takes
 * format 1 alone (FORMAT): no image is ever held to one half. The trailer lies in the slot's payload part after the
 * payload, so the flash's layout is unchanged; the payload's room shrinks by the trailer. docs/os-orders.md.
 */
#define URDOS_OSU_FORMAT_HYBRID 2u
#define URDOS_OSU_PQ_CONTEXT "URDOS-OS"
#define URDOS_OSU_PQ_CONTEXT_LEN 8u
/* The trailer's octets for a parameter set: the set, the public key, the signature; 0 for a value that names none. */
uint32_t urdos_osu_trailer_len(uint8_t set);
/* The ML-DSA public key's octets of a set (FIPS 204 Table 2), 0 for none: urdos/pq.h's table, no ML-DSA code linked. */
uint32_t urdos_osu_pq_public_len(uint8_t set);
#define URDOS_OSU_SIGNED_LEN 64u
#define URDOS_OSU_HEADER_LEN (URDOS_OSU_SIGNED_LEN + URDOS_RSP_SIGNATURE_LEN)
#define URDOS_OSU_VERSION_LEN 3u
#define URDOS_OSU_IIN_LEN 4u
/* The trusted keys a boot code holds at most: the first and a second kept offline to replace it, and two spare. */
#define URDOS_OSU_KEYS_MAX 4u
/*
 * Two tiers of OS keys. Of the boot code's keys, those `urdos_osu_trust.roots` names are root keys (at most one: the
 * owner's, kept offline): a root key signs a rotation and nothing else, any other key never signs a rotation (verdict
 * ROOT). The first install binds the root key the boot code holds and the operational key that signed it; a rotation,
 * signed by the bound root, replaces the operational key, which then is no constant of the boot code: an image or
 * order signed by it names the key index URDOS_OSU_KEY_ROTATED, the operational key the record holds, proven at every
 * start by the rotation order the record keeps beside it (urdos_osu_keys_now). docs/os-orders.md has the format.
 */
#define URDOS_OSU_KEY_ROTATED URDOS_OSU_KEYS_MAX
#define URDOS_OSU_TRUST_KEYS (URDOS_OSU_KEYS_MAX + 1u)
/*
 * A payload ciphered for transport (SGP.25 v2.1 Annex A O.CONFID-UPDATE-IMAGE.LOAD) is not built: with the
 * firmware readable over the debug port until the board is sealed a transport key would protect nothing,
 * and the key belongs in the chip's OTP with sealing. An image with the flag is refused, by name.
 */
#define URDOS_OSU_FLAG_CIPHERED 0x01u
/*
 * "a update flag" that keeps the installed profiles. An update without it ends in a factory reset
 * of the store (the EID with its keys and certificates kept, every counter back to 0); with it
 * the store is kept as it is, the counters of what it keeps with it (urdos_osu_reset_rows below).
 */
#define URDOS_OSU_FLAG_RETAIN 0x02u
/*
 * A deletion of the installed OS, "completely wiped". The image is no firmware then but an order of
 * URDOS_OSU_ORDER_LEN octets: the EID of the card (16), the identity of the image it deletes (urdos_osu_info.id)
 * and the installation's number (urdos_osu_record.installs, 4 octets), so that an order signed for one card and
 * one installation is not taken by another, nor by a later installation of the same image. Never with RETAIN.
 */
#define URDOS_OSU_FLAG_DELETE 0x04u
#define URDOS_OSU_EID_LEN 16u
#define URDOS_OSU_ORDER_LEN (URDOS_OSU_EID_LEN + 32u + 4u)
/*
 * A terminate, the card TERMINATED for good: its order is a deletion's, signed by the
 * operational key; the boot code makes the life-cycle unit say TERMINATED, then wipes
 * as for a deletion, and from then on starts no OS and takes no order (urdos_osu_boot).
 */
#define URDOS_OSU_FLAG_TERMINATE 0x08u
/*
 * An OS key rotation, signed by the bound root key: a deletion's order followed by the rotation's number
 * (4, above every rotation taken) and the new operational key's public point (65, '04' X Y on NIST P-256).
 * Taken by the loader at once, no start of the boot code and no reset (urdos_osu_rotate); never armed.
 */
#define URDOS_OSU_FLAG_ROTATE 0x10u
#define URDOS_OSU_ROTATE_LEN (URDOS_OSU_ORDER_LEN + 4u + URDOS_RSP_PUBLIC_LEN)
/*
 * A rotation of format 2 names the new operational key whole: its point, then its ML-DSA parameter set and the
 * SHA-256 of its ML-DSA public key (URDOS_OSU_PQ_KEY_LEN octets from URDOS_OSU_ORDER_LEN + 4, which are what its
 * fingerprint is taken over, urdos_osu_key_identity). Its public key travels in the trailer of every image it signs.
 */
#define URDOS_OSU_PQ_KEY_LEN (URDOS_RSP_PUBLIC_LEN + 1u + 32u)
#define URDOS_OSU_ROTATE_HYBRID_LEN (URDOS_OSU_ORDER_LEN + 4u + URDOS_OSU_PQ_KEY_LEN)
/* The tier that signs an order: the operational key or the root key. */
#define URDOS_OSU_TIER_OPERATIONAL 0u
#define URDOS_OSU_TIER_ROOT 1u
/*
 * X(name, flag, length, tier, words): the orders, one table (tools/urdos_build/orders.py and tools/os_image.py hold theirs
 * to it, tests/test_osupdate.c compares them row by row). An order is no firmware: it never starts, its payload is
 * exactly `length` octets, and a header carries one order flag at most and never RETAIN with one.
 */
#define URDOS_OSU_ORDER_ROWS(X)                                                                                              \
    X(DELETE, URDOS_OSU_FLAG_DELETE, URDOS_OSU_ORDER_LEN, URDOS_OSU_TIER_OPERATIONAL, "delete the OS, everything wiped (86)")     \
    X(TERMINATE, URDOS_OSU_FLAG_TERMINATE, URDOS_OSU_ORDER_LEN, URDOS_OSU_TIER_OPERATIONAL, "the card TERMINATED for good (78, 97)") \
    X(ROTATE, URDOS_OSU_FLAG_ROTATE, URDOS_OSU_ROTATE_LEN, URDOS_OSU_TIER_ROOT, "a new operational key (97)")
#define URDOS_OSU_FLAG_ORDERS (URDOS_OSU_FLAG_DELETE | URDOS_OSU_FLAG_TERMINATE | URDOS_OSU_FLAG_ROTATE)
/* The order's payload length for its flag; 0 for flags that name no order (an image). */
uint32_t urdos_osu_order_length(uint8_t flags);
/* The same for an image of `format`: a rotation of format 2 is URDOS_OSU_ROTATE_HYBRID_LEN. */
uint32_t urdos_osu_order_length_in(uint8_t format, uint8_t flags);
/* The starts a new image is given to confirm itself before the boot code returns to the image before it. */
#define URDOS_OSU_TRIAL_STARTS 3u

/* X(name, value, board): the boards an image is made for. */
#define URDOS_OSU_TARGET_ROWS(X)                                     \
    X(WORKSTATION, 1u, "ports/host: the card as a process")          \
    X(PICO2, 2u, "ports/pico2: the Raspberry Pi Pico 2, RP2350A")
typedef enum {
#define X(name, value, board) URDOS_OSU_TARGET_##name = (value),
    URDOS_OSU_TARGET_ROWS(X)
#undef X
    URDOS_OSU_TARGET_END
} urdos_osu_target;

/*
 * X(name, value, words): INFOOS4, "the impact of the eUICC OS Update on the eUICC services" (SGP.21 v3.1 Table 40), in the
 * three cases SGP.21 v3.1 Annex K.3 names.
 */
#define URDOS_OSU_IMPACT_ROWS(X)                                                                          \
    X(NONE, 0u, "no impact at all for the services and for the End User")                                 \
    X(TEMPORARY, 1u, "temporary impact on some services which may not be available during the update")  \
    X(PERMANENT, 2u, "the impact may be permanent")
typedef enum {
#define X(name, value, words) URDOS_OSU_IMPACT_##name = (value),
    URDOS_OSU_IMPACT_ROWS(X)
#undef X
    URDOS_OSU_IMPACT_END
} urdos_osu_impact;

/*
 * X(name, words): every answer of a check, one reason each; an image wrong in several ways gets the first in the order
 * urdos_osu_check meets them, which is this order. CHECK_FAILED is "could not tell", never "wrong": the crypto library
 * had no memory. ISSUER, ORDER and WRITE are the loader's alone.
 */
#define URDOS_OSU_VERDICT_ROWS(X)                                                        \
    X(OK, "accepted")                                                                    \
    X(SHORT, "fewer octets than a header")                                               \
    X(READ, "the medium did not give the octets")                                        \
    X(MAGIC, "no UrdOS OS image")                                                        \
    X(FORMAT, "a format this code does not read")                                        \
    X(TARGET, "made for another board")                                                  \
    X(CIPHERED, "a ciphered payload, which is not supported")                            \
    X(FLAGS, "a flag the format does not define")                                        \
    X(IMPACT, "an impact on the services outside the three of SGP.21 v3.1 Annex K.3")    \
    X(KEY, "no trusted key of that index")                                               \
    X(LENGTH, "a payload of nothing, longer than a slot takes, or an order of another length") \
    X(CUT, "the octets end before the payload does")                                     \
    X(SIGNATURE, "the signature does not verify under the key")                          \
    X(ROLLBACK, "a rollback version below the floor")                                    \
    X(HASH, "the payload is not the one the header signs")                               \
    X(CHECK_FAILED, "the crypto library could not tell")                                 \
    X(ISSUER, "an image of another EUM than the card's")                                 \
    X(ORDER, "a block out of order, or octets past the image")                           \
    X(WRITE, "the stage slot did not take the octets")                                   \
    /* The life of the installed OS. */                           \
    X(BOUND, "signed by a trusted key that is not the one the installed OS is bound to") \
    X(REPLAY, "an update that resets the card at the running rollback version, or an order for another installation") \
    X(NO_OS, "no OS is installed: nothing to update or delete")                          \
    X(UNCONFIRMED, "the running image is on trial and has not confirmed its start")                    \
    /* The two tiers of keys (met by the header's check after KEY, and by urdos_osu_admit). */           \
    X(ROOT, "signed by the other tier: a root key signs a rotation alone, the operational key never one") \
    X(LIFECYCLE, "a terminate on a region without a life-cycle unit")                                    \
    X(TERMINATED, "the card is TERMINATED: no OS starts and no order is taken")                          \
    /* The post-quantum half (met by the check right after SIGNATURE). */                               \
    X(PQ, "the ML-DSA half: a public key that is not the trusted one, or a signature that does not verify")
typedef enum {
#define X(name, words) URDOS_OSU_##name,
    URDOS_OSU_VERDICT_ROWS(X)
#undef X
    URDOS_OSU_VERDICTS
} urdos_osu_verdict;
/* The words of a verdict; "?" for a value that is none. */
const char *urdos_osu_verdict_words(urdos_osu_verdict verdict);

/* What the header says, read whole. */
typedef struct {
    uint8_t target;
    uint8_t key;
    uint8_t flags;
    uint8_t impact;
    uint8_t reboots;
    uint8_t sgp22[URDOS_OSU_VERSION_LEN];
    uint8_t version[URDOS_OSU_VERSION_LEN];
    uint8_t iin[URDOS_OSU_IIN_LEN];
    uint32_t rollback;
    uint32_t payload_len;
    uint8_t hash[URDOS_SHA256_LEN];
    /*
     * The image's identity: SHA-256 of its 64 signed octets, which hold the payload's hash, so one value names header and
     * payload together (two images with the same payload and another rollback version or IIN are two images). Written
     * once the signature verified.
     */
    uint8_t id[URDOS_SHA256_LEN];
    /*
     * The fingerprint of the key that signed it (urdos_osu_key_identity), once the signatures verified:
     * what an installation is bound to. Format 1: SHA-256 of the public point (65 octets); format 2: of the
     * point, the ML-DSA set and the SHA-256 of the ML-DSA public key, so that one value binds both halves.
     */
    uint8_t key_id[URDOS_SHA256_LEN];
    uint8_t format;
    /* Format 2: the ML-DSA set of the signer and the trailer's octets after the payload; 0 for format 1. */
    uint8_t pq_set;
    uint32_t trailer_len;
    /*
     * The image is the one a rotation named as running (urdos_osu_check_named): its signature, by an operational key the
     * rotation retired, is not looked at; its identity is what the root's signature holds. `key_id` is all zeroes then.
     */
    bool named;
} urdos_osu_info;

/*
 * Where an image is read from: the header at `header_at`, the payload from `payload_at`, `room` octets of it there to
 * read (a file: what follows the header; a slot: the slot's payload part) and `capacity` the most a payload may be
 * (the slot's payload part on either). A read is `len` octets at `at`, false when the medium does not give them.
 */
typedef struct {
    bool (*read)(void *ctx, uint32_t at, uint8_t *out, size_t len);
    void *ctx;
    uint32_t header_at;
    uint32_t payload_at;
    uint32_t room;
    uint32_t capacity;
} urdos_osu_source;

/*
 * The keys and the board a check holds an image to: the boot code's constants (at most URDOS_OSU_KEYS_MAX), and with
 * an installed OS one more, URDOS_OSU_KEY_ROTATED (urdos_osu_keys_now). A key whose curve is none is no key.
 * `roots`: bit i set for a root key at index i, at most one; 0 for a boot code of one tier, which takes no rotation.
 */
/* The ML-DSA half of a key: its parameter set (0: none) and the SHA-256 of its public key. */
typedef struct {
    uint8_t set;
    uint8_t hash[URDOS_SHA256_LEN];
} urdos_osu_pq_key;
/* ML-DSA's verification as urdos/pq.h has it: the port gives it to a boot code that holds ML-DSA keys. */
typedef urdos_pq_verdict urdos_osu_pq_verify(uint8_t set, urdos_pq_read *pk, void *pk_ctx, uint32_t pk_at, urdos_pq_read *sig,
                                             void *sig_ctx, uint32_t sig_at, const uint8_t *ctx, size_t ctx_len,
                                             const uint8_t *msg, size_t msg_len);
typedef struct {
    const urdos_rsp_public_key *keys;
    size_t key_count;
    uint8_t target;
    uint8_t roots;
    /*
     * The ML-DSA halves of `keys` (key_count of them), NULL for a boot code of ECDSA alone (format 1). With them:
     * `verify` (the port's: urdos_mldsa_verify), and for a boot code with a root key the root's ML-DSA public key
     * whole (`root_public`, of the root's set), which proves the rotation a record keeps (its trailer keeps no key).
     */
    const urdos_osu_pq_key *pq;
    urdos_osu_pq_verify *verify;
    const uint8_t *root_public;
} urdos_osu_trust;
/*
 * A key's fingerprint: SHA-256 of its point, or with an ML-DSA half (pq not NULL, its set not 0) of the point, the set and
 * the hash of the ML-DSA public key (65 + 1 + 32 octets). False when the library could not tell.
 */
bool urdos_osu_key_identity(const urdos_rsp_public_key *key, const urdos_osu_pq_key *pq, uint8_t out[URDOS_SHA256_LEN]);

/*
 * The header alone, the 64 signed octets and the signature not looked at: MAGIC, FORMAT, TARGET, CIPHERED, FLAGS,
 * IMPACT, KEY, ROOT, LENGTH. `info` is written whatever the answer, as far as it was read.
 */
urdos_osu_verdict urdos_osu_header(const uint8_t header[URDOS_OSU_HEADER_LEN], const urdos_osu_trust *trust, uint32_t capacity,
                                   urdos_osu_info *info);
/*
 * An image whole: the header, the payload's length against `room` (CUT), the signature, the rollback version against
 * `floor`, then the payload's hash. `info` is written for every answer past SHORT and READ of the header.
 */
urdos_osu_verdict urdos_osu_check(const urdos_osu_source *source, const urdos_osu_trust *trust, uint32_t floor,
                                  urdos_osu_info *info);
/*
 * The same, but an image whose identity is `named` (a rotation's, NULL for none) passes a signature that does not verify
 * (info->named): the rotation's root signature holds that identity, so the image runs after its operational key retired.
 */
urdos_osu_verdict urdos_osu_check_named(const urdos_osu_source *source, const urdos_osu_trust *trust, uint32_t floor,
                                        const uint8_t *named, urdos_osu_info *info);

/* ---- the firmware region (core/src/osupdate_boot.c) ---- */

/*
 * Two slots of equal size, each the header in its first `payload_at` octets and the firmware after;
 * one of them runs (the record's `active`), the other takes an update and, until the update
 * confirms its start, keeps nothing the boot code needs. An image is the same octets in either
 * slot: the port makes the slot it starts appear at one address (the Pico 2: ports/pico2/osboot.c).
 *
 * The record, one program unit of the region kept in either of two erase units, the newer valid one in force:
 *    0  4  "UOS2"           4  4  sequence          8  1  state, urdos_osu_state     9  1  outcome, urdos_osu_outcome
 *   10  1  the verdict of the last refusal          11  1  present: 1 an OS is installed and bound, 0 none
 *   12  4  the floor: the lowest rollback version the boot code runs or installs
 *   16  1  active: the slot that runs, 0 or 1      17  1  tries: trial starts made     18  1  reset, urdos_osu_reset
 *   19  1  the armed image's flags (RETAIN, DELETE, TERMINATE)
 *   20  3  the running image's OS version          23  3  the OS version it replaced (O.TOE_IDENTIFICATION)
 *   26  1  the bound key's index (as the boot code's keys number it; the identity below is what counts)     27  1  0
 *   28  4  the running image's rollback version
 *   32 32  the running image's identity (urdos_osu_info.id)
 *   64 32  the identity of the image before it, in the other slot until an update is written there; 0 for none
 *   96 32  the bound key: SHA-256 of its public point ("the same key" for an update or a deletion)
 *  128  4  installs: installations made on this region, a deletion's order names the one it deletes; it never falls
 *  132 32  the bound root key: SHA-256 of its public point; 0 for none
 *  164  4  rotations: the number of the last rotation taken; it never falls, a deletion included
 *  168  4  the reset floor: the rollback version of the last update without RETAIN started on trial (
 *          recorded when that trial is decided): an update that resets the card at or below it is REPLAY, whether that trial confirmed or reverted
 *  172 16  0               188  4  CRC-32 of octets 0 to 187
 * Octet 26, the operational key's index: a constant of the boot code (0 to 3), or URDOS_OSU_KEY_ROTATED, when the copy
 * keeps the rotation that brought the key in its next program unit (the order's header and payload, 249 octets), which
 * is written before the record's unit so that a copy is in force with both or not at all.
 */
#define URDOS_OSU_RECORD_LEN 192u
typedef enum {
    URDOS_OSU_STATE_IDLE = 0,
    URDOS_OSU_STATE_PENDING,  /* an image in the slot that does not run passed the loader's checks and waits for the boot code */
    URDOS_OSU_STATE_TRIAL,    /* that image is started on trial and has not confirmed yet */
    URDOS_OSU_STATE_DELETING  /* a deletion was taken: the wipe is carried on at every start until it ends */
} urdos_osu_state;
#define URDOS_OSU_STATES 4u
/* X(name, value, words): the status of the execution of the last update (SGP.21 v3.1 Table 39, OSUpd3). */
#define URDOS_OSU_OUTCOME_ROWS(X)                                                                                     \
    X(NONE, 0u, "no update since the record began")                                                                   \
    X(INSTALLED, 1u, "the image was installed: an update that confirmed its start, or the first OS of a region")    \
    X(REFUSED, 2u, "the armed image was refused at the start; the image before it runs")                             \
    X(FALLBACK, 3u, "the running image did not pass; the image before it, in the other slot, runs")                 \
    X(REVERTED, 4u, "the new image did not confirm its start within URDOS_OSU_TRIAL_STARTS; the image before it runs") \
    X(DELETED, 5u, "the OS was deleted under its bound key and everything it held wiped")                           \
    X(TERMINATED, 6u, "the card was TERMINATED: everything wiped, nothing starts again")
typedef enum {
#define X(name, value, words) URDOS_OSU_OUTCOME_##name = (value),
    URDOS_OSU_OUTCOME_ROWS(X)
#undef X
    URDOS_OSU_OUTCOMES
} urdos_osu_outcome;
/* What the store owes the OS that starts next ("during a delete or update everything shall be factory reset"). */
typedef enum {
    URDOS_OSU_RESET_NONE = 0,
    URDOS_OSU_RESET_FACTORY /* wipe the store, then put back what the carry holds (urdos_osu_factory_reset) */
} urdos_osu_reset;

typedef struct {
    uint32_t sequence;
    uint8_t state;
    uint8_t outcome;
    uint8_t verdict;
    uint8_t present;
    uint32_t floor;
    uint8_t active;
    uint8_t tries;
    uint8_t reset;
    uint8_t flags;
    uint8_t version[URDOS_OSU_VERSION_LEN];
    uint8_t previous[URDOS_OSU_VERSION_LEN];
    uint8_t key;
    uint32_t rollback;
    uint8_t hash[URDOS_SHA256_LEN];
    uint8_t before[URDOS_SHA256_LEN];
    uint8_t bound[URDOS_SHA256_LEN];
    uint32_t installs;
    uint8_t root[URDOS_SHA256_LEN];
    uint32_t rotations;
    uint32_t reset_floor;
} urdos_osu_record;

/*
 * A firmware region on a flash (the store's urdos_flash: programs whole program units once between erases): two slots of
 * `slot_size` octets at `slot_at`, the header in a slot's first `payload_at` octets and the payload after; two erase
 * units for the record; `carry_size` octets at `carry_at` (whole erase units) for what a factory reset keeps. `store` is
 * the card's store, which a deletion wipes whole (NULL: a region without one, which no deletion is taken on). Every
 * part a whole number of erase units, none overlapping.
 */
typedef struct urdos_osu_medium {
    const urdos_flash *flash;
    uint32_t slot_at[2];
    uint32_t slot_size;
    uint32_t payload_at;
    uint32_t record_at[2];
    uint32_t carry_at;
    uint32_t carry_size;
    const urdos_flash *store;
    urdos_osu_trust trust;
    /*
     * The life-cycle unit (urdos/lifecycle.h): TERMINATED there, no OS starts; a terminate
     * order writes it. NULL: a region without one, on which no terminate is taken (LIFECYCLE).
     */
    const urdos_flash *lifecycle;
} urdos_osu_medium;

/*
 * Whether the layout is one the functions below can use: false for any overlap, misalignment or size out of reach, a
 * program unit under 256 octets or an erase unit under two of them (the record and the rotation it keeps), more than one root key.
 */
bool urdos_osu_medium_valid(const urdos_osu_medium *medium);
/* The source of the image in slot 0 or 1. */
urdos_osu_source urdos_osu_slot(const urdos_osu_medium *medium, uint8_t slot);
/* The record in force; false when neither copy is valid (a region never started: no OS, the floor 0). */
bool urdos_osu_record_read(const urdos_osu_medium *medium, urdos_osu_record *record);
/*
 * A new record, written into the copy that is not in force, its sequence one past the old one's; a record whose key is
 * URDOS_OSU_KEY_ROTATED takes the rotation the copy in force keeps along. False when not written.
 */
bool urdos_osu_record_write(const urdos_osu_medium *medium, urdos_osu_record *record);

/*
 * The keys an image is held to now: the boot code's, and at URDOS_OSU_KEY_ROTATED the operational key the record
 * holds: the constant it names, or the point of the rotation the copy in force keeps, which is held again to the
 * bound root's signature, to the record (installations, rotation, the key's fingerprint) and to its own hash. `named`
 * is the identity of the image that ran when that rotation was taken (urdos_osu_check_named). A key that does not
 * hold is none (the images it signed do not run: fail secure). False when the crypto library could not tell.
 */
typedef struct {
    urdos_rsp_public_key keys[URDOS_OSU_TRUST_KEYS];
    urdos_osu_pq_key pq[URDOS_OSU_TRUST_KEYS];
    urdos_osu_trust trust;
    urdos_osu_record record;
    bool has_named;
    uint8_t named[URDOS_SHA256_LEN];
} urdos_osu_keys;
bool urdos_osu_keys_now(const urdos_osu_medium *medium, urdos_osu_keys *keys);
/* Every erase unit of [at, at + len) that is not all erased, erased; `unit` one program unit of scratch. False when one is refused. */
bool urdos_osu_wipe(const urdos_flash *flash, uint32_t at, uint32_t len, uint8_t *unit);

/* What the boot code decided. */
typedef enum {
    URDOS_OSU_BOOT_RUN = 0, /* `slot` holds an image that passed: run it */
    URDOS_OSU_BOOT_NONE     /* no image passes and none could be put there: nothing runs (fail secure, SGP.25 v2.1 A.3.1) */
} urdos_osu_boot_answer;
typedef struct {
    urdos_osu_boot_answer answer;
    uint8_t slot;            /* the slot to start */
    bool trial;              /* a trial start: the port arms its watchdog, the OS confirms (urdos_osu_confirm) */
    urdos_osu_info info;     /* of the image that runs */
    urdos_osu_record record; /* in force after the boot code's writes */
    urdos_osu_verdict exec;  /* the check of the image that runs, or of the active slot's when none does */
    bool terminated;         /* the card is TERMINATED: nothing runs, ever; exec is TERMINATED */
} urdos_osu_boot_result;
/*
 * The boot code's decision, before anything runs:
 * - a TERMINATED card (its life-cycle unit, or a record whose outcome says so) starts nothing and takes nothing: its wipe
 *   (both slots, the carry, the store) and its record are carried on at every start; the record and the unit stay
 *   readable, the only inspection the card allows (the port's, or a reading of the flash);
 * - a deletion under way is carried on: both slots, the carry and the store wiped, then the record says no OS;
 * - an armed image is checked again and admitted (urdos_osu_admit): a terminate makes the life-cycle unit TERMINATED
 *   first; a deletion order starts the deletion; an update is
 *   started on trial, with the factory reset owed unless it retains the profiles; a refusal is recorded and the image
 *   before it runs;
 * - a trial is given URDOS_OSU_TRIAL_STARTS starts, each counted in the record before it is made; then the image before it;
 * - with no OS installed, the first image that passes in slot 0, then slot 1, is installed under any trusted key that is no
 *   root and the region bound to that key and to the boot code's root key; with one, only an image under the bound
 *   operational key runs, or the image a rotation named as running;
 * - an active image that is wrong (not one the check could not tell about) gives way to the image before it in the other
 *   slot when that is the very image the record names and it passes the floor; otherwise nothing runs.
 * The floor rises to the running image's rollback version once it runs confirmed, never before and never down. A power cut
 * anywhere leaves a region the next call finishes. `unit` is one program unit of scratch.
 */
urdos_osu_boot_result urdos_osu_boot(const urdos_osu_medium *medium, uint8_t *unit, size_t unit_len);

/* ---- the life of the installed OS (core/src/osupdate_life.c) ---- */

/*
 * An image that passed urdos_osu_check, held to the region's record: NO_OS with no OS installed (a first OS is
 * installed by the boot code alone, from a slot written by hand); with one, UNCONFIRMED while a trial runs; a
 * rotation: ROOT unless signed by the bound root (none bound included) or when it would make the root the operational
 * key, REPLAY unless it names the running image and installation and a rotation number above the record's; anything
 * else: ROOT when signed by the bound root, BOUND for another key than the bound operational one, REPLAY for an
 * update without RETAIN whose rollback version is not above the running image's nor above the reset floor (a signed
 * update resets the card once at most) and for an order that names another installation than the record's. `order` is
 * the order's octets for an order (the EID in them is the loader's to hold against the card's), NULL otherwise.
 */
urdos_osu_verdict urdos_osu_admit(const urdos_osu_record *record, const urdos_osu_info *info, const uint8_t *order);
/*
 * The new OS confirms its start: a trial becomes the running image, the image before it is kept as such,
 * and the floor rises to its rollback version. True when the record says IDLE afterwards (nothing to do
 * included). Called by the OS once its card is set up, after a factory reset it owes is done. `running`
 * is the slot the caller runs from (the port reads it from its own mapping, ports/pico2/osupdate_region.c
 * osboot_running_slot): a trial is confirmed only by the image of the trial's slot, never by the image
 * before it, which runs while the trial waits for a start that could not be counted.
 */
bool urdos_osu_confirm(const urdos_osu_medium *medium, uint8_t running);
/*
 * A rotation order that passed urdos_osu_check and urdos_osu_admit, in `slot` (the stage slot): taken at once (decision
 * 97, "without a reset"): one record written into the copy not in force, with the order kept beside it, so that a power
 * cut leaves the old operational key or the new one, never neither. The image before the running one, which the order
 * was loaded over, is named no more. False when not written (the old key stands).
 */
bool urdos_osu_rotate(const urdos_osu_medium *medium, uint8_t slot);

/*
 * X(name, item, keep, why): every item of the platform (urdos/platform.h URDOS_PLATFORM_ITEMS), classed for
 * an update that resets the card. KEEP: put aside in the carry and put back ("Eid with keys and certs is
 * retained"), and the factory's constants no function changes; GONE: what the OS made, counters among them,
 * absent after the reset (an absent counter is 0); INITIAL: put back from another item kept (the default
 * SM-DP+ address from its initial one). The eUICC's private keys (urdos_platform_key_get) are kept as well;
 * everything that is no item (profiles, domains, applets, areas, key sets, metadata, notifications, the eIM's
 * files, the seed) is GONE. tests/test_osupdate.c compares this list with URDOS_PLATFORM_ITEMS row by row.
 */
#define URDOS_OSU_KEEP 1u
#define URDOS_OSU_GONE 0u
#define URDOS_OSU_INITIAL 2u
#define URDOS_OSU_RESET_ROWS(X)                                                                                        \
    X(EID, URDOS_PLATFORM_EID, URDOS_OSU_KEEP, "the EID")                                                             \
    X(CERT_EUICC_NIST, URDOS_PLATFORM_CERT_EUICC_NIST, URDOS_OSU_KEEP, "its certificate")                            \
    X(CERT_EUICC_BRP, URDOS_PLATFORM_CERT_EUICC_BRP, URDOS_OSU_KEEP, "its certificate")                              \
    X(CERT_EUM_NIST, URDOS_PLATFORM_CERT_EUM_NIST, URDOS_OSU_KEEP, "the EUM's certificate of its chain")             \
    X(CERT_EUM_BRP, URDOS_PLATFORM_CERT_EUM_BRP, URDOS_OSU_KEEP, "the EUM's certificate of its chain")               \
    X(CI_KEYS, URDOS_PLATFORM_CI_KEYS, URDOS_OSU_KEEP, "the CI keys its chain ends in")                              \
    X(DEFAULT_DP_ADDRESS, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, URDOS_OSU_INITIAL, "back to the one the card was made with") \
    X(MEMORY_RESET_INTENT, URDOS_PLATFORM_MEMORY_RESET_INTENT, URDOS_OSU_GONE, "a memory reset under way: nothing left to reset") \
    X(DEFAULT_DP_ADDRESS_INITIAL, URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, URDOS_OSU_KEEP, "made with the card")   \
    X(ROOT_DS_ADDRESS, URDOS_PLATFORM_ROOT_DS_ADDRESS, URDOS_OSU_KEEP, "made with the card, changed by no function") \
    X(RAT, URDOS_PLATFORM_RAT, URDOS_OSU_KEEP, "the EUM's, changed by no function")                                  \
    X(EIM_CONFIG, URDOS_PLATFORM_EIM_CONFIG, URDOS_OSU_GONE, "the eIM associations and their counters")              \
    X(EIM_TOKEN, URDOS_PLATFORM_EIM_TOKEN, URDOS_OSU_GONE, "a counter: back to 0")                                    \
    X(DEVICE_STATE, URDOS_PLATFORM_DEVICE_STATE, URDOS_OSU_GONE, "the profiles' rollback and fallback state")         \
    X(SAS_NUMBER, URDOS_PLATFORM_SAS_NUMBER, URDOS_OSU_KEEP, "the EUM's accreditation, made with the card")          \
    X(FAULTS, URDOS_PLATFORM_FAULTS, URDOS_OSU_GONE, "a counter: back to 0")                                    \
    X(FAULT_LIMIT, URDOS_PLATFORM_FAULT_LIMIT, URDOS_OSU_KEEP, "made with the image, changed by no function")   \
    X(JC_VIEWS, URDOS_PLATFORM_JC_VIEWS, URDOS_OSU_GONE, "the applets' views go with the applets")                    \
    X(IPAE_STATE, URDOS_PLATFORM_IPAE_STATE, URDOS_OSU_GONE, "what the IPAe owes the eIMs, which go")                 \
    X(EIM_TLS_CRL, URDOS_PLATFORM_EIM_TLS_CRL, URDOS_OSU_KEEP, "made with the image")                                \
    X(EIM_INJECT_PORT, URDOS_PLATFORM_EIM_INJECT_PORT, URDOS_OSU_GONE, "written with the eIM's configuration")        \
    X(UI_CONFIGS, URDOS_PLATFORM_UI_CONFIGS, URDOS_OSU_GONE, "the USAT Interpreter's personalisation")                   \
    X(UI_KEYS, URDOS_PLATFORM_UI_KEYS, URDOS_OSU_GONE, "the interpreter's configuration keys, written when personalised") \
    X(UI_DATA, URDOS_PLATFORM_UI_DATA, URDOS_OSU_GONE, "the interpreter's other data, administered")                 \
    X(UI_PAGES, URDOS_PLATFORM_UI_PAGES, URDOS_OSU_GONE, "the interpreter's page pool, administered")                \
    X(SUSPENDED, URDOS_PLATFORM_SUSPENDED, URDOS_OSU_GONE, "a suspension of the card's session state")               \
    X(RSP_OT_KEY, URDOS_PLATFORM_RSP_OT_KEY, URDOS_OSU_GONE, "a download's one-time key")                             \
    X(RSP_LTR, URDOS_PLATFORM_RSP_LTR, URDOS_OSU_KEEP, "a time reference that never goes back")                       \
    X(CRL_KEPT, URDOS_PLATFORM_CRL_KEPT, URDOS_OSU_GONE, "what LoadCRL left")                                          \
    X(KEY_DEK_POLICY, URDOS_PLATFORM_KEY_DEK_POLICY, URDOS_OSU_KEEP, "the issuer's policy, made with the image")         \
    X(FACTORY_ISDA, URDOS_PLATFORM_FACTORY_ISDA, URDOS_OSU_KEEP, "the ISD-A as made, put back by a reset")         \
    X(FACTORY_ISDR, URDOS_PLATFORM_FACTORY_ISDR, URDOS_OSU_KEEP, "the ISD-R's key sets as made, put back by a reset")              \
    X(ELF_UPGRADE, URDOS_PLATFORM_ELF_UPGRADE, URDOS_OSU_GONE, "an ELF Upgrade Session: the load files it is about go with the reset")       \
    X(CI_INFO, URDOS_PLATFORM_CI_INFO, URDOS_OSU_KEEP, "what the card keeps of each CI key beside it (A321)")           \
    X(ECASD_KEYS, URDOS_PLATFORM_ECASD_KEYS, URDOS_OSU_KEEP, "the EUM key set as made, the ECASD made again from it (A322)")      \
    X(ECASD_STAGE, URDOS_PLATFORM_ECASD_STAGE, URDOS_OSU_GONE, "a renewal sequence's blocks: the sequence goes with the reset")       \
    X(IPAE_SETTINGS, URDOS_PLATFORM_IPAE_SETTINGS, URDOS_OSU_GONE, "an eIM's settings: the eIMs go, the image's come back")       \
    X(IPAE_SETTINGS_INITIAL, URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, URDOS_OSU_KEEP, "made with the image")       \
    X(IPAE_MCC, URDOS_PLATFORM_IPAE_MCC, URDOS_OSU_GONE, "the last country seen: the first after the reset is new")       \
    X(HPSIM_POLL_INTERVAL, URDOS_PLATFORM_HPSIM_POLL_INTERVAL, URDOS_OSU_KEEP, "the HPSIM's poll interval, made with the image")
/* The octets of the carry at most: its header and the items of the most octets URDOS_OSU_RESET_ROWS keeps. */
#define URDOS_OSU_CARRY_MAX 8192u

/*
 * What a factory reset keeps put aside in the region's carry, before the update is armed: the platform's shape, the
 * items URDOS_OSU_RESET_ROWS keeps, the eUICC's private keys, and a seed for the card's random numbers drawn from the
 * card's own (the card's next draws do not repeat it). Written whole, read back and held to its CRC. `scratch` is
 * URDOS_OSU_SCRATCH octets.
 */
#define URDOS_OSU_SCRATCH 1024u
bool urdos_osu_carry_write(const urdos_osu_medium *medium, const struct urdos_platform *platform, const uint8_t seed[32],
                           uint8_t *scratch);
/* Whether the carry is whole: its header, its length inside the room and its CRC. */
bool urdos_osu_carry_valid(const urdos_osu_medium *medium);
/* Whether the store owes a factory reset (the record says so). */
bool urdos_osu_reset_owed(const urdos_osu_medium *medium);

/* What a factory reset makes the store again with: the port's store, its memory and the default file system's place. */
typedef struct urdos_osu_rebuild {
    const urdos_flash *flash;  /* the store's flash (medium->store) */
    urdos_store *store;
    uint16_t *map;
    uint16_t logical;          /* the store's logical pages, as the port mounts it */
    struct urdos_platform *platform;
    const struct urdos_platform_memory *memory;
    struct urdos_profile *profile; /* the default file system's, closed again at the end */
    uint16_t *table;
    uint16_t entries;
    urdos_fs *fs;
} urdos_osu_rebuild;
/*
 * The factory reset an update owes: every erase unit of the store wiped, the store and a platform of the carried
 * shape formatted, the default file system made (in the shape's last slot, as the image tool makes it), the kept
 * items and keys and the seed put back, the default SM-DP+ address set from its initial one; then the record
 * says nothing is owed, and the carry is wiped. Done again from the start after a power cut anywhere (the record
 * still owes it). True when nothing is owed afterwards (nothing owed at all included); with nothing owed and a
 * carry left behind by a cut, the carry is wiped. Run by the OS at its start, before its card answers anything.
 */
bool urdos_osu_factory_reset(const urdos_osu_medium *medium, const urdos_osu_rebuild *rebuild, uint8_t *scratch);

/*
 * The ISD-A as the factory made it, kept in the platform item FACTORY_ISDA (URDOS_OSU_KEEP, so the carry takes
 * it through a reset). An update with RETAIN keeps the store and with it the ISD-A's key sets as they are; a
 * factory reset makes the ISD-A again from the item: its record, the key sets the factory gave it (values,
 * counters, attributes) and its two areas. The item: format 1, the record (AID length, AID 16, privileges 3,
 * life cycle, MSL length, MSL 2, TAR count, TARs 12), the heap's and the package area's room (2 each), the key
 * sets' count, then each set: its version, counter (5) and three keys (type, length, MAC length, value 32, the
 * attributes as urdos_sd_key_attributes lists them: usage length, usage 2, access, access given, purpose
 * length, purpose 2, details length, details 16). Keys of a PSK, RSA or ECC record are not kept.
 */
#define URDOS_OSU_ISDA_SETS_MAX 4u
#define URDOS_OSU_ISDA_SET_LEN (1u + 5u + 3u * (3u + 32u + 25u))
#define URDOS_OSU_ISDA_MAX (1u + 37u + 4u + 1u + URDOS_OSU_ISDA_SETS_MAX * URDOS_OSU_ISDA_SET_LEN)
/* At the factory, in the transaction that is open: the ISD-A of the platform's file system (index 0) and its key sets into the item. */
bool urdos_osu_isda_keep(struct urdos_platform *platform, uint16_t heap_room, uint16_t package_room);
/* At a factory reset, in the transaction that is open: the ISD-A made again from the item; true with no item (none made). */
bool urdos_osu_isda_put_back(struct urdos_platform *platform);
/*
 * At the factory, in the transaction that is open, once every key line of the image was stored
 * (ports/host/provision.c host_provision_isda): the item FACTORY_ISDA taken again with the rooms it holds, so that
 * it has the key sets of the script's owner=isda lines as well as the identity's. True with no item (no ISD-A
 * made); false when the ISD-A has more key sets than URDOS_OSU_ISDA_SETS_MAX (the image is refused, never cut).
 */
bool urdos_osu_isda_retake(struct urdos_platform *platform);

/*
 * The ISD-R's key sets as the factory gave them, kept in the platform item FACTORY_ISDR by the
 * rule of FACTORY_ISDA: an update with RETAIN keeps the store and the key sets as PUT KEY and
 * the counters left them; a factory reset makes the ISD-R's record again (core/src/sd_isdr.c
 * urdos_sd_isdr_make, its content fixed by SGP.02) and puts back the key sets the factory gave
 * it. The item: format 1, the key sets' count, then each set: its version, counter (5) and
 * three keys (type, length, MAC length, access, access given, value 32). An ISD-R key line
 * carries no other attribute (ports/host/provision.c isdr_line_refused: no keyUsageQualifier),
 * so the item has none, and a key that has one is refused, not cut. Two sets at most (UrdOS's
 * choice): the Pico 2's carry has 7,936 octets (0x2000 less a program unit of 256), and every
 * item at its most, a curve's two certificates counted as the pair their writers allow
 * (URDOS_ISDR_CERTIFICATES_MAX), CI_INFO and ECASD_KEYS included, takes 6,984 of them
 * (tests/test_osupdate.c test_carry_worst). Keys of a PSK record (SCP81 '40' to '4F') are not
 * kept, as for the ISD-A. Absent when the image made no ISD-R record.
 */
#define URDOS_OSU_ISDR_SETS_MAX 2u
#define URDOS_OSU_ISDR_SET_LEN (1u + 5u + 3u * (5u + 32u))
#define URDOS_OSU_ISDR_MAX (2u + URDOS_OSU_ISDR_SETS_MAX * URDOS_OSU_ISDR_SET_LEN)
/* At the factory, in the transaction that is open: the ISD-R's key sets into the item (none: the item removed). */
bool urdos_osu_isdr_keep(struct urdos_platform *platform);
/* At a factory reset, in the transaction that is open, after the ISD-A's: the ISD-R made again; true with no item. */
bool urdos_osu_isdr_put_back(struct urdos_platform *platform);

/* ---- the OS update application of the running card (core/src/osupdate_load.c) ---- */

/*
 * Its AID: a proprietary one, 'F0' then "URDOS-OSU" in ASCII. TS 101 220 v19 clause 4.0
 * has an AID of a RID of 5 octets and a PIX of up to 11 (Figure 4.1); a first octet 'F'
 * is the proprietary category of ISO/IEC 7816-4, which is not in the library (X9).
 */
#define URDOS_OSU_AID { 0xF0u, 0x55u, 0x52u, 0x44u, 0x4Fu, 0x53u, 0x2Du, 0x4Fu, 0x53u, 0x55u }
#define URDOS_OSU_AID_LEN 10u
/* GET DATA's tag for the status (P1 P2), UrdOS's own: a private constructed tag. */
#define URDOS_OSU_STATUS_TAG 0xFF70u

/*
 * The port's region and the loader's RAM. A load begins when the application is selected and ends with the image armed
 * or refused; a card reset or another selection leaves it, and the next selection starts again from nothing.
 */
typedef struct urdos_osu_place {
    const urdos_osu_medium *medium;
    bool open;            /* selected, and nothing refused or finished since */
    bool sequence;        /* a STORE DATA sequence is going on: its next block is `block` (GPCS v2.4 clause 11.11.2.2) */
    uint8_t channel;      /* the logical channel the application was selected on */
    uint8_t slot;         /* the slot the load writes: the one that does not run */
    uint16_t block;
    uint32_t received;    /* octets of the image taken */
    uint32_t total;       /* the image's length once its header is in; 0 before */
    uint8_t header[URDOS_OSU_HEADER_LEN];
    uint8_t unit[URDOS_STORE_PAGE_MAX];
    uint32_t unit_at;     /* the slot offset of the program unit in `unit` */
    bool unit_used;
    uint8_t last;         /* urdos_osu_verdict of the last load, OK before the first */
    uint8_t scratch[URDOS_OSU_SCRATCH]; /* the carry's items on their way (urdos_osu_carry_write) */
} urdos_osu_place;

struct urdos_card;
/*
 * The port gives the card its region (and with it the OS update application and osUpdateSupport); NULL takes them
 * away. False, and nothing given, for a region urdos_osu_medium_valid refuses.
 */
bool urdos_osu_attach(struct urdos_card *card, urdos_osu_place *place);
/* Whether the card has the capability: a region given. EUICCInfo2's osUpdateSupport (SGP.22 v2.7 clause 5.7.8). */
bool urdos_osu_supported(const struct urdos_card *card);
/* The running image's OS version from the record, for euiccFirmwareVer; false without a region or a record. */
bool urdos_osu_running_version(const struct urdos_card *card, uint8_t version[URDOS_OSU_VERSION_LEN]);

#endif
