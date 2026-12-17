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
 * UrdOS: Secure Channel Protocol '03', the card's side.
 * GlobalPlatform Card Specification v2.3 Amendment D v1.1.2 ("Amendment D" below), with the Card Specification v2.4
 * ("GPCS") for what the amendment moved there: Annex B.2 (AES, CBC, CMAC, padding), clause 10 (the general rules),
 * clause 11.1.3 (the general error conditions) and clause 11.1.4 (the class byte); and the Common Implementation
 * Configuration v2.1 ("CIC"), which the UICC Configuration v2.0 clause 3.1.2 makes the definition of SCP03 for a UICC,
 * for what a refused INITIALIZE UPDATE or EXTERNAL AUTHENTICATE does (CIC clauses 5.4.2 and 5.7.2: terminated).
 *
 * A library over buffers: it knows no card, no file system, no security domain registry and no logical channel.
 * Whoever owns a channel (a security domain) holds one urdos_scp03 per session and hands the static keys in. AES, CBC
 * and CMAC come from urdos/crypto.h, wiping from urdos/wipe.h; nothing is allocated. Every function says what the
 * card answers: a status word, with the session aborted where Amendment D clause 5.6 says so.
 *
 * S8 and S16 modes. Amendment D v1.2 (Table 5-1 b1) adds S16: challenges, cryptograms, the C-MAC and the R-MAC of 16
 * octets ("L" '0080' for the cryptograms and the pseudo-random challenge, clauses 6.2.2.1 to 6.2.2.3; Lc '10' for
 * INITIALIZE UPDATE and '20' for EXTERNAL AUTHENTICATE, Tables 7-2 and 7-5). The mode is the session's, from the "i" it
 * was initiated with (urdos_scp03_s_len); S8 is computed as Amendment D v1.1.2 has it, unchanged.
 *
 * The status words are those of the documents: '6A88' (Table 7-4), '6300' (Table 7-7), '6985' (clauses 6.2.2.1 and
 * 7.1.3.7, CIC clause 5.4.2) and the general error conditions of GPCS Table 11-10. Amendment D names no status word
 * for its "security error" (clause 5.6); of Table 11-10 it is '6982', security status not satisfied, which CIC clause
 * 5.4.2.3 also gives for a C-MAC of EXTERNAL AUTHENTICATE that does not verify.
 */
#ifndef URDOS_SCP03_H
#define URDOS_SCP03_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/sw.h"

#define URDOS_SCP03_KEY_MAX 32u
#define URDOS_SCP03_CHALLENGE 8u
/* Amendment D v1.2 Tables 7-2 and 7-3: the challenges and cryptograms of S16 mode. */
#define URDOS_SCP03_CHALLENGE_MAX 16u
#define URDOS_SCP03_BLOCK 16u
/* The C-MAC and the R-MAC as they travel: the eight most significant octets of the CMAC (clauses 6.2.4, 6.2.5), in S8
 * mode; all 16 in S16 mode (Amendment D v1.2), URDOS_SCP03_MAC_MAX. */
#define URDOS_SCP03_MAC 8u
#define URDOS_SCP03_MAC_MAX 16u
/* Table 7-3: key diversification data, key information, card challenge, card cryptogram and the sequence counter. */
#define URDOS_SCP03_DIVERSIFICATION 10u
#define URDOS_SCP03_SEQUENCE 3u
#define URDOS_SCP03_INIT_RESPONSE 29u
/* The longest, S16 with the sequence counter: 10 + 3 + 16 + 16 + 3 (Amendment D v1.2 Table 7-3). */
#define URDOS_SCP03_INIT_RESPONSE_MAX 48u
/* GPCS clause 10.7: the Secure Channel Protocol identifier of the key information. */
#define URDOS_SCP03_PROTOCOL 0x03u
/* Clause 6.2.2.1: the AID of the application invoking the secure channel, in the pseudo-random card challenge. */
#define URDOS_SCP03_AID_MIN 5u
#define URDOS_SCP03_AID_MAX 16u
/* Clause 6.2.2.1: a sequence counter of three octets; an INITIALIZE UPDATE at this value is refused. */
#define URDOS_SCP03_SEQUENCE_MAX 0xFFFFFFu
/* GPCS clause 11.1.5: Lc of one octet, a command data field of 255 octets at most and 256 of response data. */
#define URDOS_SCP03_COMMAND_MAX 261u
#define URDOS_SCP03_RESPONSE_MAX 256u
/* Table 7-7: authentication of host cryptogram failed. urdos/sw.h has the family '63 CX' only. */
#define URDOS_SCP03_SW_HOST_CRYPTOGRAM ((urdos_sw)0x6300u)

/*
 * "i", Table 5-1 of Amendment D v1.2: b1 S8 (0) or S16 (1) mode, b5 the card challenge (0 random, 1 pseudo-random), b7
 * b6 the response protection the card offers ('00' none, '01' R-MAC, '11' R-MAC and R-ENCRYPTION), b4 to b2 RFU and
 * zero, b8 reserved. urdos_scp03_i_valid says which of the 256 values the table allows: '00', '10', '20', '30', '60',
 * '70' and each of them with b1 set. urdos_scp03_s_len: 8 for S8, 16 for S16.
 */
#define URDOS_SCP03_I_S16 0x01u
#define URDOS_SCP03_I_PSEUDO_RANDOM 0x10u
#define URDOS_SCP03_I_RMAC 0x20u
#define URDOS_SCP03_I_RMAC_RENC 0x60u
bool urdos_scp03_i_valid(uint8_t i);
size_t urdos_scp03_s_len(uint8_t i);

/*
 * The security level, as the bits of P1 of EXTERNAL AUTHENTICATE (Table 7-6) and of the Current Security Level
 * (clause 5.5, GPCS Table 10-1). AUTHENTICATED is set in the Current Security Level and never in P1.
 */
#define URDOS_SCP03_C_MAC 0x01u
#define URDOS_SCP03_C_DECRYPTION 0x02u
#define URDOS_SCP03_R_MAC 0x10u
#define URDOS_SCP03_R_ENCRYPTION 0x20u
#define URDOS_SCP03_AUTHENTICATED 0x80u
/* GPCS v2.4 Table 10-1 (page 153) b7, never beside AUTHENTICATED; an SCP11a or SCP11c
 * session of an OCE that is not the domain's owner (GP Amendment F v1.2 clause 4.7). */
#define URDOS_SCP03_ANY_AUTHENTICATED 0x40u
/* Table 7-6 has six values of P1: '00', '01', '03', '11', '13' and '33'. */
bool urdos_scp03_level_valid(uint8_t p1);

/* The commands of Table 7-1. */
#define URDOS_SCP03_INS_INITIALIZE_UPDATE 0x50u
#define URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE 0x82u
#define URDOS_SCP03_INS_BEGIN_RMAC_SESSION 0x7Au
#define URDOS_SCP03_INS_END_RMAC_SESSION 0x78u

typedef enum {
    URDOS_SCP03_NONE = 0,    /* no session: NO_SECURITY_LEVEL, commands pass unchecked (clause 5.6) */
    URDOS_SCP03_INITIATED,   /* INITIALIZE UPDATE answered; only EXTERNAL AUTHENTICATE goes on */
    URDOS_SCP03_OPEN,        /* authenticated: every command is held to the level */
    URDOS_SCP03_ABORTED      /* a security error ended it; commands are refused until it is terminated */
} urdos_scp03_state;

/* The static keys of one key set (Table 6-1): Key-ENC, Key-MAC and Key-DEK of one length, 16, 24 or 32. */
typedef struct urdos_scp03_keys {
    uint8_t len;
    uint8_t enc[URDOS_SCP03_KEY_MAX];
    uint8_t mac[URDOS_SCP03_KEY_MAX];
    uint8_t dek[URDOS_SCP03_KEY_MAX];
} urdos_scp03_keys;

/* One Secure Channel Session. Zeroes are URDOS_SCP03_NONE. It holds session keys: urdos_scp03_terminate wipes it. */
typedef struct urdos_scp03 {
    uint8_t state;         /* urdos_scp03_state */
    uint8_t i;             /* the options the session was initiated with */
    uint8_t level;         /* URDOS_SCP03_* bits of P1 in force, 0 until OPEN */
    uint8_t session_level; /* the level of EXTERNAL AUTHENTICATE, which END R-MAC SESSION returns to (clause 7.1.4.1) */
    uint8_t next_level;    /* the level from the next command on: BEGIN and END R-MAC SESSION do not apply to themselves */
    uint8_t key_len;
    bool response_due;     /* a command was unwrapped and its response has not been wrapped */
    bool rmac_session;     /* between BEGIN R-MAC SESSION and END R-MAC SESSION */
    /*
     * A102: 0 for SCP03, '11' for a session SCP11 set up (urdos/scp11.h): Amendment D's secure messaging all the
     * same (GP Amendment F v1.2 clause 4.4), BEGIN and END R-MAC SESSION refused. not_authenticated: SCP11b's
     * session, whose Current Security Level has C_MAC and R_MAC and no AUTHENTICATED (Amd F clause 4.7).
     */
    uint8_t protocol;
    bool not_authenticated;
    /* With not_authenticated, ANY_AUTHENTICATED in the level (SCP11a and SCP11c, Amd F clause 4.7). */
    bool any_authenticated;
    uint8_t s_enc[URDOS_SCP03_KEY_MAX];
    uint8_t s_mac[URDOS_SCP03_KEY_MAX];
    uint8_t s_rmac[URDOS_SCP03_KEY_MAX];
    uint8_t chaining[URDOS_SCP03_BLOCK];            /* the MAC chaining value (clause 5.3) */
    uint8_t host_cryptogram[URDOS_SCP03_CHALLENGE_MAX]; /* what EXTERNAL AUTHENTICATE has to bring, 8 or 16 octets */
    uint32_t counter;      /* the encryption counter of the session (clause 6.2.6) */
} urdos_scp03;

/*
 * The sequence counter of a key set, counted up for an INITIALIZE UPDATE (clause 6.2.2.1): `*sequence` is the stored
 * value and becomes the new one, which `octets` gets as the response carries it. '69 85' at the maximum, and nothing
 * is changed. The caller keeps the counter: zero for a new or wholly replaced key set, stored when it was counted up.
 */
urdos_sw urdos_scp03_sequence_next(uint32_t *sequence, uint8_t octets[URDOS_SCP03_SEQUENCE]);

/*
 * The card challenge of a session with the pseudo-random option (clause 6.2.2.1): from Key-ENC, the sequence counter of
 * the key set (its new value) and the AID of the application that owns the channel, 5 to 16 octets. A random
 * challenge is the caller's generator's. False for a key set, a counter or an AID outside these bounds.
 */
bool urdos_scp03_pseudo_challenge(const urdos_scp03_keys *keys, uint32_t sequence, const uint8_t *aid, size_t aid_len,
                                  uint8_t challenge[URDOS_SCP03_CHALLENGE]);
/* The same of `challenge_len` octets, 8 (S8) or 16 (S16, "L" '0080', Amendment D v1.2 clause 6.2.2.1); false for another. */
bool urdos_scp03_pseudo_challenge_s(const urdos_scp03_keys *keys, size_t challenge_len, uint32_t sequence, const uint8_t *aid,
                                    size_t aid_len, uint8_t *challenge);

/*
 * INITIALIZE UPDATE (clause 7.1.1): ends whatever session `channel` held, derives the session keys and both cryptograms,
 * and writes the response data field (Table 7-3: key diversification data, key information, card challenge, card
 * cryptogram, and the sequence counter when "i" has the pseudo-random option) to `out`. `key_version` is the version
 * of `keys` as the response names it; `sequence` is read only with the pseudo-random option.
 * '90 00'; '67 00' for a host challenge of another length than the mode's (8, or 16 in S16 mode; the card challenge is as long); '6A 88' for a key set that is not three keys of 16,
 * 24 or 32 octets (clause 7.1.1.3); '64 00' for what only the caller can get wrong (an "i" outside Table 5-1, no
 * room for the response). After anything but '90 00' the channel holds no session.
 */
urdos_sw urdos_scp03_initialize_update(urdos_scp03 *channel, const urdos_scp03_keys *keys, uint8_t i, uint8_t key_version,
                                       const uint8_t diversification[URDOS_SCP03_DIVERSIFICATION], const uint8_t *host_challenge,
                                       size_t host_challenge_len, const uint8_t *card_challenge,
                                       const uint8_t sequence[URDOS_SCP03_SEQUENCE], uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * EXTERNAL AUTHENTICATE (clause 7.1.2): the whole command APDU as received (Table 7-5: a class with GlobalPlatform
 * secure messaging, Lc '10', or '20' in S16 mode, no Le). Verifies its C-MAC over the MAC chaining value of zeroes (clause 6.2.3) and the
 * host cryptogram, takes the security level of P1, and opens the session.
 * '90 00'; '69 85' when the command before it was not an INITIALIZE UPDATE that was answered, an open or an aborted
 * session included (clause 7.1.2.1, CIC v2.1 clause 5.4.2); '67 00', '6E 00', '6D 00' and '6A 86' for a command that
 * is not the one of Table 7-5, the last also for a P1 outside Table 7-6 or one that asks for what "i" did not offer
 * (CIC clauses 5.4.2.1 and 5.4.2.2); '69 82' for a wrong C-MAC (CIC clause 5.4.2.3); '63 00' for a wrong host
 * cryptogram (Table 7-7). Whatever it refuses, the session there was is terminated, not aborted (CIC clause 5.4.2:
 * "If this command is rejected, whatever the reason, then the Secure Channel Session shall be terminated"): the keys
 * are wiped and the next command is not checked (clause 5.6). Its response is never protected (clause 6.2.5).
 */
urdos_sw urdos_scp03_external_authenticate(urdos_scp03 *channel, const uint8_t *apdu, size_t len);

/*
 * A command inside a session, in place (clauses 6.2.4 and 6.2.6): `apdu` is the command as received, header, Lc, data
 * field with its C-MAC, and Le when there is one (which the C-MAC does not cover). Verifies the C-MAC, deciphers the
 * data field when the level has C-DECRYPTION, takes the padding off, and leaves the plain command in `apdu` with its
 * new length: the header with the secure messaging indication of the class cleared and the logical channel number
 * kept, Lc and the data when there is data, Le when there was one.
 * With no session it leaves the command as it is and answers '90 00', and so it does in a session of the level "no
 * secure messaging expected" (clause 5.6). After INITIALIZE UPDATE any command but EXTERNAL AUTHENTICATE passes the
 * same way and the initiation is dropped (clause 5.2: it starts again). With the session aborted, or a check failed,
 * it answers '69 82', `*len` becomes 0, and the session is (or stays) aborted.
 */
urdos_sw urdos_scp03_unwrap(urdos_scp03 *channel, uint8_t *apdu, size_t *len);

/*
 * The non-segmented command of a chain of DELETE, INSTALL or PUT KEY commands (GPCS v2.4 clause 11.1.5.1,
 * pages 163 and 164: "Security shall be applied to the command data before segmenting it into several commands";
 * "the C-MAC shall be computed over the non-segmented command and shall be appended only at the end of the last
 * command of the sequence"; "command data field encryption/decryption ... over the non-segmented command data
 * field"). One command of the session: the counter counts it once and the MAC chaining value moves once. `header`:
 * CLA INS P1 P2 of the last command ("P1 and P2 shall be set as for the last command"); its class is made the plain
 * one on success. `buf`: URDOS_SCP03_WHOLE_HEAD octets that are the function's, then `*len` octets, the parts' data
 * fields concatenated, the C-MAC at their end. The C-MAC is over the MAC chaining value, the header with the class
 * of clause 6.2.4, the length of the data field with its C-MAC ("coded on 3 bytes with values from '00 01 00' to
 * '00 FF FF'" above 255, else on one as a single command has it) and the data field without the C-MAC. The plain
 * data field is left at &buf[URDOS_SCP03_WHOLE_HEAD] with its length; the head holds nothing after. '69 82' with
 * the session aborted for a C-MAC that does not verify, a cipher that does not decipher or padding that is not
 * there, as urdos_scp03_unwrap; '69 82' also outside a session at C-MAC (the caller asks only inside one).
 */
#define URDOS_SCP03_WHOLE_HEAD 23u
#define URDOS_SCP03_WHOLE_MAX 0xFFFFu
urdos_sw urdos_scp03_unwrap_whole(urdos_scp03 *channel, uint8_t header[4], uint8_t *buf, size_t *len);

/*
 * The response to that command, in place (clauses 6.2.5 and 6.2.7): `data` holds `*len` octets of response data and
 * has room for `cap`; ciphered when the level has R-ENCRYPTION and there is data, the R-MAC appended when the level
 * has R-MAC, computed over the MAC chaining value, the data and `sw`. At such a level no protection applies to an
 * error status (anything but '90 00', '62 XX' and '63 XX') and no data goes with it: the data is wiped and `*len`
 * becomes 0. Only the response of a command that urdos_scp03_unwrap took in an open session is protected; any other
 * is left as it is, and so is every response at a level without R-MAC.
 * False when the protected response does not fit `cap` or the 256 octets of a response (GPCS clause 11.1.5): the
 * data is wiped, `*len` is 0, the session goes on (GPCS clause 10.2.3 aborts for a command, never for a response),
 * and the caller answers with an error status alone. False as well when the cipher fails, and that aborts the
 * session. A response longer than one APDU goes through urdos_scp03_wrap_long.
 */
bool urdos_scp03_wrap(urdos_scp03 *channel, uint8_t *data, size_t *len, size_t cap, urdos_sw sw);

/* The most response data urdos_scp03_wrap can protect within `cap` octets at the level in force: asked between unwrap and wrap. */
size_t urdos_scp03_response_room(const urdos_scp03 *channel, size_t cap);

/* A response longer than one APDU, and one entry for a command that reaches a domain. */

/* The octets in front of the response data that urdos_scp03_wrap_long writes over: a counter block, then the MAC chaining value. */
#define URDOS_SCP03_HEAD 16u

/*
 * A response of any length, in place (GPCS v2.4 clause 11.1.5.2: when it is chained with '61 XX' and GET RESPONSE,
 * "the R-MAC (if requested) shall be computed over the non-segmented response data and shall be appended only to the
 * response of the last GET RESPONSE command of the sequence", and the whole is ciphered once). `buffer` holds
 * URDOS_SCP03_HEAD octets that are the function's to write, then `*len` octets of response data with room for `cap`
 * (the head not counted). The same rules and the same octets as urdos_scp03_wrap, without its bound of 256: the
 * protected data, the R-MAC at its end, `*len` the new length, all from &buffer[URDOS_SCP03_HEAD]; the transport cuts
 * it into GET RESPONSEs. False when it does not fit `cap` (the data is wiped, the session goes on) or the cipher fails
 * (the session is aborted). The head holds nothing of the session when it returns: it is zeroes once a response was
 * protected, and untouched where nothing was.
 */
bool urdos_scp03_wrap_long(urdos_scp03 *channel, uint8_t *buffer, size_t *len, size_t cap, urdos_sw sw);

/* The most response data urdos_scp03_wrap_long can protect within `cap` octets (the head not counted). */
size_t urdos_scp03_response_room_long(const urdos_scp03 *channel, size_t cap);

/* What urdos_scp03_command left to the owner of the channel. */
typedef enum {
    URDOS_SCP03_STEP_COMMAND = 0,       /* the command, unwrapped in place, is the owner's to process; then urdos_scp03_wrap */
    URDOS_SCP03_STEP_ANSWERED,          /* `*sw` alone is the answer; nothing goes to the owner */
    URDOS_SCP03_STEP_INITIALIZE_UPDATE, /* INITIALIZE UPDATE: the session there was is terminated; the owner
                                           checks the command and calls urdos_scp03_initialize_update. Also
                                           SCP11's INTERNAL AUTHENTICATE ('88') and MUTUAL AUTHENTICATE ('82' with
                                           P2 not '00') (A102): terminated the same way, the owner's to process */
    URDOS_SCP03_STEP_TRANSPORT          /* GET RESPONSE: the transport's, never the session's; the session is unchanged */
} urdos_scp03_step;

/*
 * One command APDU as it reaches the domain that owns `channel`, in the order the documents ask for:
 * - GET RESPONSE (TS 102 221 v18.4 Table 10.5, '0X', '4X' or '6X' 'C0') is the transport's: over T=0 it fetches the
 *   response of INITIALIZE UPDATE (clause 7.3.1.1.4) or of a command inside the session, and is no command of it;
 * - INITIALIZE UPDATE ('8X', 'CX' or 'EX' '50') terminates the session there was before anything is checked (clause
 *   5.6; CIC v2.1 clause 5.7.2, terminated "whatever the reason" it is refused), and goes to the owner;
 * - EXTERNAL AUTHENTICATE ('8X', 'CX' or 'EX' '82') is answered here: '69 85' and terminated when `c_mac_required`
 *   (the card in SECURED or CARD_LOCKED) and P1 is '00', CIC v2.1 clause 5.4.2.1; else urdos_scp03_external_authenticate;
 * - every other command goes through urdos_scp03_unwrap: STEP_COMMAND with the plain command, or STEP_ANSWERED with
 *   its '69 82'.
 * Fewer than the four octets of a header go to urdos_scp03_unwrap as they are. `*len` is 0 after STEP_ANSWERED. `*sw`
 * is '90 00' but after STEP_ANSWERED.
 */
urdos_scp03_step urdos_scp03_command(urdos_scp03 *channel, bool c_mac_required, uint8_t *apdu, size_t *len, urdos_sw *sw);

/*
 * BEGIN R-MAC SESSION (clause 7.1.3), for the owner of the channel to call when the unwrapped command is INS '7A':
 * `data` is its plain data field, the LV coded 'data' the card does not interpret. The response of every later
 * command carries an R-MAC (P1 '10'), or is ciphered and carries one (P1 '30'); the response of this command is
 * still as the level before had it (clauses 7.1.3.3 and 7.1.3.6).
 * '90 00'; '6A 86' for another P1 or P2 than Tables 7-9 and 7-10 have, or a P1 that asks for what "i" did not
 * offer; '67 00' for a data field that is not one LV; '69 85' for the cases of clause 7.1.3.7, outside a session,
 * and for a second BEGIN without an END in between, which the document leaves open (clause 7.1.3.1). No error
 * aborts the session.
 */
urdos_sw urdos_scp03_begin_rmac(urdos_scp03 *channel, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len);

/*
 * END R-MAC SESSION (clause 7.1.4), for INS '78' the same way: `len` is the length of its plain data field, which
 * holds nothing once the C-MAC is off. Its own response still carries the R-MAC; from the next command on the
 * level is the one of EXTERNAL AUTHENTICATE again.
 * '90 00'; '6A 86' for another P1 or P2 than '00' and '03' (Table 7-12); '67 00' for a data field; '69 85' with no
 * R-MAC session to end. No error ends the R-MAC session or the secure channel (clause 7.1.4.1).
 */
urdos_sw urdos_scp03_end_rmac(urdos_scp03 *channel, uint8_t p1, uint8_t p2, size_t len);

/*
 * Sensitive data (a key in PUT KEY) under Key-DEK, in place (clause 6.2.8): CBC with an ICV of zeroes over whole
 * blocks. False for a length that is not a positive multiple of 16 or a key set that is none.
 */
bool urdos_scp03_decrypt_sensitive(const urdos_scp03_keys *keys, uint8_t *data, size_t len);

/*
 * The Current Security Level (clause 5.5, GPCS Table 10-1): 0, NO_SECURITY_LEVEL, outside an open session; else
 * AUTHENTICATED and the URDOS_SCP03_* bits in force. And the end of the session, which wipes it (clause 5.6, GPCS
 * clause 10.2.3): for a new selection of the application, the end of its logical channel, a reset.
 */
uint8_t urdos_scp03_level(const urdos_scp03 *channel);
void urdos_scp03_terminate(urdos_scp03 *channel);

#endif
