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
 * UrdOS: Secure Channel Protocol '03', the card's side (core/include/urdos/scp03.h).
 *
 * GlobalPlatform Card Specification v2.3 Amendment D v1.1.2 ("Amendment D"; a clause or table without a document is
 * one of its own), the Card Specification v2.4 ("GPCS") and the Common Implementation Configuration v2.1 ("CIC"),
 * which the UICC Configuration v2.0 clause 3.1.2 makes the definition of SCP03 for a UICC. The session keys, the
 * cryptograms and the pseudo-random card challenge come from one derivation (clause 4.1.5); a command carries a C-MAC
 * chained to the one before it (clauses 5.3 and 6.2.4) and may be ciphered (clause 6.2.6); a response may carry an
 * R-MAC and be ciphered (clauses 6.2.5 and 6.2.7). The rules of clause 5.6 decide when a session is aborted, CIC
 * v2.1 clauses 5.4.2 and 5.7.2 when one is terminated by a command of the initiation that is refused.
 *
 * The tree's CMAC takes one message and its CBC starts from a chaining value of zeroes (urdos/crypto.h). A MAC over
 * the MAC chaining value and a message is computed over a copy of both; and CBC with an ICV that is itself the
 * encryption of a block (clauses 6.2.6 and 6.2.7) is that CBC over the block followed by the data, since its first
 * output block is the ICV.
 */
#include <string.h>

#include "urdos/cla.h"
#include "urdos/crypto.h"
#include "urdos/ins.h"
#include "urdos/mask.h"
#include "urdos/scp03.h"
#include "urdos/wipe.h"

_Static_assert(URDOS_SCP03_BLOCK == URDOS_AES_BLOCK, "the block of the protocol is the block of AES");

/* Table 4-1: the derivation constants. Every other value is RFU and derives nothing here. */
#define DERIVE_CARD_CRYPTOGRAM 0x00u
#define DERIVE_HOST_CRYPTOGRAM 0x01u
#define DERIVE_CARD_CHALLENGE 0x02u
#define DERIVE_S_ENC 0x04u
#define DERIVE_S_MAC 0x06u
#define DERIVE_S_RMAC 0x07u

/* Clause 4.1.5: the label of 12 octets, the separation indicator, "L" on two octets and the counter "i". */
#define DERIVE_FIXED 16u
/* The longest context: both challenges in S16 mode, 32 octets (Amendment D v1.2 clause 6.2.1), longer than the sequence
 * counter and an AID of clause 6.2.2.1 (19); in S8 mode the challenges are 16 octets. */
#define DERIVE_CONTEXT_MAX (2u * URDOS_SCP03_CHALLENGE_MAX)
_Static_assert(DERIVE_CONTEXT_MAX >= URDOS_SCP03_SEQUENCE + URDOS_SCP03_AID_MAX, "the pseudo-random challenge's context fits");
#define CHALLENGES (2u * URDOS_SCP03_CHALLENGE_MAX)

/* CLA, INS, P1, P2 and Lc: what the C-MAC covers before the data field (clause 6.2.4). */
#define HEADER 5u
/* GPCS clause 11.1.5: Lc is one octet. */
#define LC_MAX 255u
/* The longest message under a MAC after the chaining value: a header and a data field, or response data and SW. */
#define MAC_MESSAGE_MAX (HEADER + LC_MAX)
/* The longest data field that is ciphered: whole blocks beside a MAC within 255 or 256 octets. */
#define CIPHER_MAX 240u

/* GP Amendment F v1.2 clause 6.1.1: SCP11's identifier, a session's protocol (urdos_scp03.protocol); INTERNAL AUTHENTICATE. */
#define SCP11_PROTOCOL 0x11u
#define INS_INTERNAL_AUTHENTICATE 0x88u
/* Amendment D v1.2 clauses 6.2.4 and 6.2.5: the C-MAC and the R-MAC as a session sends them, 8 octets or 16 (S16). */
#define MAC_LEN(channel) urdos_scp03_s_len((channel)->i)
/* Tables 7-9 and 7-10, Table 7-12. */
#define BEGIN_RMAC_P2 0x01u
#define END_RMAC_P1 0x00u
#define END_RMAC_P2 0x03u

static bool key_set_usable(const urdos_scp03_keys *keys)
{
    return keys != NULL && (keys->len == 16u || keys->len == 24u || keys->len == 32u);
}

bool urdos_scp03_i_valid(uint8_t i)
{
    /* Amendment D v1.2 Table 5-1: b8 and b4 to b2 zero, b1 S8 or S16; b7 b6 '00', '01' or '11', never R-ENCRYPTION
     * without R-MAC. */
    return (i & 0x8Eu) == 0u && (i & URDOS_SCP03_I_RMAC_RENC) != 0x40u;
}

size_t urdos_scp03_s_len(uint8_t i)
{
    /* Amendment D v1.2 Table 5-1 b1: '0' S8 mode, '1' S16 mode. */
    return ((i & URDOS_SCP03_I_S16) != 0u) ? URDOS_SCP03_CHALLENGE_MAX : URDOS_SCP03_CHALLENGE;
}

bool urdos_scp03_level_valid(uint8_t p1)
{
    /* Table 7-6, its six rows from the bottom up. */
    return p1 == 0x00u || p1 == 0x01u || p1 == 0x03u || p1 == 0x11u || p1 == 0x13u || p1 == 0x33u;
}

/* What "i" offered of the response protection a P1 asks for (Table 5-1 against Tables 7-6 and 7-9). */
static bool offered(uint8_t i, uint8_t p1)
{
    if ((p1 & URDOS_SCP03_R_ENCRYPTION) != 0u && (i & URDOS_SCP03_I_RMAC_RENC) != URDOS_SCP03_I_RMAC_RENC) {
        return false;
    }
    return (p1 & URDOS_SCP03_R_MAC) == 0u || (i & URDOS_SCP03_I_RMAC) != 0u;
}

/*
 * Clause 4.1.5: the KDF in counter mode of NIST SP 800-108 with CMAC as its PRF, over the label, '00', "L", the
 * counter and the context. "L" is '0040', '0080', '00C0' or '0100'; the PRF runs twice for the last two.
 */
static bool derive(const uint8_t *key, size_t key_len, uint8_t constant, const uint8_t *context, size_t context_len, uint8_t *out,
                   size_t out_len)
{
    uint8_t input[DERIVE_FIXED + DERIVE_CONTEXT_MAX];
    uint8_t block[URDOS_SCP03_BLOCK];
    size_t done = 0u;
    uint8_t counter = 1u;
    bool ok = context_len <= DERIVE_CONTEXT_MAX && (out_len == 8u || out_len == 16u || out_len == 24u || out_len == 32u);

    if (ok) {
        memset(input, 0, DERIVE_FIXED);
        input[11] = constant;
        input[13] = (uint8_t)((out_len * 8u) >> 8);
        input[14] = (uint8_t)(out_len * 8u);
        memcpy(&input[DERIVE_FIXED], context, context_len);
    }
    while (ok && done < out_len) {
        size_t take = (out_len - done < URDOS_SCP03_BLOCK) ? out_len - done : URDOS_SCP03_BLOCK;

        input[15] = counter++;
        /* A424: the static Key-ENC and Key-MAC derive here, masked under the command's masks (urdos/mask.h). */
        ok = urdos_mask_aes_cmac(key, key_len, input, DERIVE_FIXED + context_len, block, sizeof(block));
        if (ok) {
            memcpy(&out[done], block, take);
        }
        done += take;
    }
    urdos_wipe(block, sizeof(block));
    urdos_wipe(input, sizeof(input));
    if (!ok) {
        urdos_wipe(out, out_len);
    }
    return ok;
}

/* The full CMAC over the MAC chaining value and a message in two parts (Figures 6-1 and 6-2). */
static bool chained_mac(const uint8_t *key, size_t key_len, const uint8_t chaining[URDOS_SCP03_BLOCK], const uint8_t *first,
                        size_t first_len, const uint8_t *second, size_t second_len, uint8_t mac[URDOS_SCP03_BLOCK])
{
    uint8_t message[URDOS_SCP03_BLOCK + MAC_MESSAGE_MAX];
    bool ok = first_len <= MAC_MESSAGE_MAX && second_len <= MAC_MESSAGE_MAX - first_len;

    if (ok) {
        memcpy(message, chaining, URDOS_SCP03_BLOCK);
        if (first_len != 0u) {
            memcpy(&message[URDOS_SCP03_BLOCK], first, first_len);
        }
        if (second_len != 0u) {
            memcpy(&message[URDOS_SCP03_BLOCK + first_len], second, second_len);
        }
        ok = urdos_aes_cmac(key, key_len, message, URDOS_SCP03_BLOCK + first_len + second_len, mac, URDOS_SCP03_BLOCK);
    }
    /* A plain command or response may have been in it. */
    urdos_wipe(message, sizeof(message));
    return ok;
}

/*
 * The block the ICV is the encryption of (clauses 6.2.6 and 6.2.7): the encryption counter, left padded with zeroes
 * to a block, with the most significant octet '80' for a response.
 */
static void counter_block(const urdos_scp03 *channel, bool response, uint8_t block[URDOS_SCP03_BLOCK])
{
    memset(block, 0, URDOS_SCP03_BLOCK);
    block[12] = (uint8_t)(channel->counter >> 24);
    block[13] = (uint8_t)(channel->counter >> 16);
    block[14] = (uint8_t)(channel->counter >> 8);
    block[15] = (uint8_t)channel->counter;
    if (response) {
        block[0] = 0x80u;
    }
}

/* Clause 6.2.6: the data field of a command deciphered in place, whole blocks under S-ENC from the command's ICV. */
static bool decipher_command(const urdos_scp03 *channel, uint8_t *data, size_t len)
{
    uint8_t work[URDOS_SCP03_BLOCK + CIPHER_MAX];
    bool ok = len != 0u && len <= CIPHER_MAX && len % URDOS_SCP03_BLOCK == 0u;

    if (ok) {
        counter_block(channel, false, work);
        /* The ICV, and behind it the ciphertext: deciphered from a chaining value of zeroes, the block after the ICV
         * is chained to the ICV. */
        ok = urdos_aes_cbc(channel->s_enc, channel->key_len, false, work, URDOS_SCP03_BLOCK, work);
        memcpy(&work[URDOS_SCP03_BLOCK], data, len);
        ok = ok && urdos_aes_cbc(channel->s_enc, channel->key_len, true, work, URDOS_SCP03_BLOCK + len, work);
        if (ok) {
            memcpy(data, &work[URDOS_SCP03_BLOCK], len);
        }
    }
    urdos_wipe(work, sizeof(work));
    return ok;
}

/* Clause 6.2.7: response data, padded to whole blocks, ciphered in place under S-ENC from the response's ICV. */
static bool encipher_response(const urdos_scp03 *channel, uint8_t *data, size_t len)
{
    uint8_t work[URDOS_SCP03_BLOCK + CIPHER_MAX];
    bool ok = len != 0u && len <= CIPHER_MAX && len % URDOS_SCP03_BLOCK == 0u;

    if (ok) {
        /* Ciphered from a chaining value of zeroes, the counter block comes out as the ICV and the data chained to it. */
        counter_block(channel, true, work);
        memcpy(&work[URDOS_SCP03_BLOCK], data, len);
        ok = urdos_aes_cbc(channel->s_enc, channel->key_len, false, work, URDOS_SCP03_BLOCK + len, work);
        if (ok) {
            memcpy(data, &work[URDOS_SCP03_BLOCK], len);
        }
    }
    urdos_wipe(work, sizeof(work));
    return ok;
}

/*
 * The class byte as the C-MAC covers it (clause 6.2.4): the logical channel number zero, bit 4 clear and bit 3 set.
 * A class of the further interindustry coding (GPCS Table 11-12: bit 7 set, the channel in bits 4 to 1, secure
 * messaging in bit 6) is taken back to the first coding (GPCS Table 11-11), in which the off-card entity computed it.
 */
static uint8_t mac_class(uint8_t cla)
{
    if ((cla & 0x40u) != 0u) {
        return (uint8_t)((cla & 0x90u) | 0x04u);
    }
    return (uint8_t)((cla & 0xF0u) | 0x04u);
}

/* The class of the plain command: no secure messaging, the logical channel number as it came (GPCS clause 11.1.4). */
static uint8_t plain_class(uint8_t cla)
{
    if ((cla & 0x40u) != 0u) {
        return (uint8_t)(cla & (uint8_t)~0x20u);
    }
    return (uint8_t)(cla & (uint8_t)~0x0Cu);
}

/* Table 7-5: '84' to '87', and the same on a logical channel of the further coding, 'E0' to 'EF' (GPCS clause 11.1.4.2). */
static bool secured_gp_class(uint8_t cla)
{
    return (cla & 0xFCu) == 0x84u || (cla & 0xF0u) == 0xE0u;
}

/* Clause 5.6: aborted, not terminated. Nothing of the session is needed again, so its keys go now. */
static urdos_sw abort_session(urdos_scp03 *channel, urdos_sw sw)
{
    urdos_wipe(channel, sizeof(*channel));
    channel->state = URDOS_SCP03_ABORTED;
    return sw;
}

/*
 * CIC v2.1 clause 5.4.2: "If this command is rejected, whatever the reason, then the Secure Channel Session shall be
 * terminated, i.e. the card challenge, session keys, and any other data relating to the Secure Channel Session shall
 * be cleared." Terminated is not aborted: the next command is not checked (clause 5.6, NO_SECURITY_LEVEL).
 */
static urdos_sw refuse_authentication(urdos_scp03 *channel, urdos_sw sw)
{
    urdos_scp03_terminate(channel);
    return sw;
}

void urdos_scp03_terminate(urdos_scp03 *channel)
{
    /* GPCS clause 10.2.3: all session data reset, the ICVs and the session keys erased. Zeroes are no session. */
    urdos_wipe(channel, sizeof(*channel));
    channel->state = URDOS_SCP03_NONE;
}

uint8_t urdos_scp03_level(const urdos_scp03 *channel)
{
    if (channel->state != URDOS_SCP03_OPEN) {
        return 0u;
    }
    /* A102: an SCP11b session is not AUTHENTICATED (GP Amendment F v1.2 clause 4.7). */
    /* ANY_AUTHENTICATED for an OCE that is not the owner (Amd F clause 4.7, GPCS v2.4 Table 10-1). */
    return (uint8_t)((channel->not_authenticated ? (channel->any_authenticated ? URDOS_SCP03_ANY_AUTHENTICATED : 0u) : URDOS_SCP03_AUTHENTICATED) |
                     channel->level);
}

urdos_sw urdos_scp03_sequence_next(uint32_t *sequence, uint8_t octets[URDOS_SCP03_SEQUENCE])
{
    /* Clause 6.2.2.1: at the maximum, "conditions of use not satisfied". */
    if (*sequence >= URDOS_SCP03_SEQUENCE_MAX) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    *sequence += 1u;
    octets[0] = (uint8_t)(*sequence >> 16);
    octets[1] = (uint8_t)(*sequence >> 8);
    octets[2] = (uint8_t)*sequence;
    return URDOS_SW_OK;
}

bool urdos_scp03_pseudo_challenge(const urdos_scp03_keys *keys, uint32_t sequence, const uint8_t *aid, size_t aid_len,
                                  uint8_t challenge[URDOS_SCP03_CHALLENGE])
{
    return urdos_scp03_pseudo_challenge_s(keys, URDOS_SCP03_CHALLENGE, sequence, aid, aid_len, challenge);
}

bool urdos_scp03_pseudo_challenge_s(const urdos_scp03_keys *keys, size_t challenge_len, uint32_t sequence, const uint8_t *aid,
                                    size_t aid_len, uint8_t *challenge)
{
    uint8_t context[DERIVE_CONTEXT_MAX];

    if (!key_set_usable(keys) || sequence > URDOS_SCP03_SEQUENCE_MAX || aid == NULL || aid_len < URDOS_SCP03_AID_MIN
        || aid_len > URDOS_SCP03_AID_MAX || (challenge_len != URDOS_SCP03_CHALLENGE && challenge_len != URDOS_SCP03_CHALLENGE_MAX)) {
        return false;
    }
    /* Clause 6.2.2.1: the sequence counter and the AID, under Key-ENC, "L" '0040' (Amendment D v1.2: '0080' in S16). */
    context[0] = (uint8_t)(sequence >> 16);
    context[1] = (uint8_t)(sequence >> 8);
    context[2] = (uint8_t)sequence;
    memcpy(&context[URDOS_SCP03_SEQUENCE], aid, aid_len);
    return derive(keys->enc, keys->len, DERIVE_CARD_CHALLENGE, context, URDOS_SCP03_SEQUENCE + aid_len, challenge, challenge_len);
}

urdos_sw urdos_scp03_initialize_update(urdos_scp03 *channel, const urdos_scp03_keys *keys, uint8_t i, uint8_t key_version,
                                       const uint8_t diversification[URDOS_SCP03_DIVERSIFICATION], const uint8_t *host_challenge,
                                       size_t host_challenge_len, const uint8_t *card_challenge,
                                       const uint8_t sequence[URDOS_SCP03_SEQUENCE], uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t context[CHALLENGES];
    uint8_t card_cryptogram[URDOS_SCP03_CHALLENGE_MAX];
    bool pseudo = (i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u;
    /* Amendment D v1.2 Tables 7-2 and 7-3: challenges and cryptograms of 8 octets in S8 mode, 16 in S16 mode. */
    size_t s = urdos_scp03_s_len(i);
    size_t need = URDOS_SCP03_DIVERSIFICATION + 3u + 2u * s + (pseudo ? URDOS_SCP03_SEQUENCE : 0u);
    bool ok;

    /* Clause 5.6: a new INITIALIZE UPDATE terminates the session there was, open or aborted. */
    urdos_scp03_terminate(channel);
    *out_len = 0u;
    /* Table 7-2: Lc '08' (Amendment D v1.2: '10' in S16 mode). Clause 7.1.1.5: "If the length of the host challenge is
     * incorrect, the command shall fail with error condition 'Wrong length'". */
    if (host_challenge == NULL || host_challenge_len != s) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 7.1.1.3 and Table 7-4: a key set without its three keys of one length. */
    if (!key_set_usable(keys)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!urdos_scp03_i_valid(i) || out == NULL || out_cap < need || diversification == NULL || card_challenge == NULL
        || (pseudo && sequence == NULL)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* Clause 6.2.1: the context of the session keys and of both cryptograms, the host and the card challenge. Taken
     * before `out` is written, which may be the buffer the host challenge came in. */
    memcpy(context, host_challenge, s);
    memcpy(&context[s], card_challenge, s);
    /* Table 6-2: S-ENC from Key-ENC, S-MAC and S-RMAC from Key-MAC, of the length of the static keys; S-RMAC only
     * when "i" offers R-MAC (clause 6.2.1). Clauses 6.2.2.2 and 6.2.2.3: the cryptograms under S-MAC, "L" '0040'
     * (Amendment D v1.2: '0080' in S16 mode). The context is both challenges, 16 octets or 32. */
    ok = derive(keys->enc, keys->len, DERIVE_S_ENC, context, 2u * s, channel->s_enc, keys->len)
         && derive(keys->mac, keys->len, DERIVE_S_MAC, context, 2u * s, channel->s_mac, keys->len)
         && ((i & URDOS_SCP03_I_RMAC) == 0u
             || derive(keys->mac, keys->len, DERIVE_S_RMAC, context, 2u * s, channel->s_rmac, keys->len))
         && derive(channel->s_mac, keys->len, DERIVE_CARD_CRYPTOGRAM, context, 2u * s, card_cryptogram, s)
         && derive(channel->s_mac, keys->len, DERIVE_HOST_CRYPTOGRAM, context, 2u * s, channel->host_cryptogram, s);
    if (!ok) {
        urdos_scp03_terminate(channel);
        urdos_wipe(card_cryptogram, sizeof(card_cryptogram));
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* Table 7-3. The key information: the Key Version Number, the protocol identifier and "i" (clause 7.1.1.6). */
    memmove(out, diversification, URDOS_SCP03_DIVERSIFICATION);
    out[10] = key_version;
    out[11] = URDOS_SCP03_PROTOCOL;
    out[12] = i;
    memcpy(&out[13], &context[s], s);
    memcpy(&out[13u + s], card_cryptogram, s);
    urdos_wipe(card_cryptogram, sizeof(card_cryptogram));
    if (pseudo) {
        memmove(&out[13u + 2u * s], sequence, URDOS_SCP03_SEQUENCE);
    }
    *out_len = need;
    channel->state = URDOS_SCP03_INITIATED;
    channel->i = i;
    channel->key_len = keys->len;
    return URDOS_SW_OK;
}

urdos_sw urdos_scp03_external_authenticate(urdos_scp03 *channel, const uint8_t *apdu, size_t len)
{
    uint8_t header[HEADER];
    uint8_t zeroes[URDOS_SCP03_BLOCK];
    uint8_t mac[URDOS_SCP03_BLOCK];
    urdos_sw sw = URDOS_SW_OK;
    uint8_t p1;

    /* Clause 7.1.2.1: a successful INITIALIZE UPDATE precedes it. CIC v2.1 clause 5.4.2: "If the previous command was
     * not a successfully processed INITIALIZE UPDATE command, then a response of '6985' shall be returned", and the
     * session there is, open or aborted, is terminated like after every other refusal of this command. */
    if (channel->state != URDOS_SCP03_INITIATED) {
        return refuse_authentication(channel, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    /* Table 7-5, by the general error conditions of GPCS Table 11-10. */
    if (apdu == NULL || len < HEADER) {
        sw = URDOS_SW_WRONG_LENGTH;
    } else if (!secured_gp_class(apdu[0])) {
        sw = URDOS_SW_CLA_NOT_SUPPORTED;
    } else if (apdu[1] != URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE) {
        sw = URDOS_SW_INS_NOT_SUPPORTED;
    } else if (!urdos_scp03_level_valid(apdu[2]) || !offered(channel->i, apdu[2]) || apdu[3] != 0x00u) {
        /* Table 7-6 and clause 7.1.2.4; a level "i" did not offer is one the card does not have. */
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if (apdu[4] != 2u * MAC_LEN(channel) || len != HEADER + 2u * MAC_LEN(channel)) {
        /* Table 7-5: Lc '10', the host cryptogram and the C-MAC (Amendment D v1.2: '20' in S16 mode). */
        sw = URDOS_SW_WRONG_LENGTH;
    }
    if (sw != URDOS_SW_OK) {
        return refuse_authentication(channel, sw);
    }
    p1 = apdu[2];
    /* Clause 6.2.3: the C-MAC of this command over a MAC chaining value of 16 octets '00'. */
    memcpy(header, apdu, HEADER);
    header[0] = mac_class(apdu[0]);
    memset(zeroes, 0, sizeof(zeroes));
    if (!chained_mac(channel->s_mac, channel->key_len, zeroes, header, HEADER, &apdu[HEADER], MAC_LEN(channel), mac)
        || !urdos_same_octets(mac, &apdu[HEADER + MAC_LEN(channel)], MAC_LEN(channel))) {
        sw = URDOS_SW_SECURITY_NOT_SATISFIED;
    } else if (!urdos_same_octets(channel->host_cryptogram, &apdu[HEADER], MAC_LEN(channel))) {
        /* Table 7-7. */
        sw = URDOS_SCP03_SW_HOST_CRYPTOGRAM;
    }
    if (sw != URDOS_SW_OK) {
        urdos_wipe(mac, sizeof(mac));
        return refuse_authentication(channel, sw);
    }
    /* Clause 6.2.3: the full C-MAC is the MAC chaining value of the next command. Clause 6.2.6: the encryption
     * counter is 1 for the first command after this one. Clause 5.6: the level is the one of P1. */
    memcpy(channel->chaining, mac, URDOS_SCP03_BLOCK);
    urdos_wipe(mac, sizeof(mac));
    urdos_wipe(channel->host_cryptogram, sizeof(channel->host_cryptogram));
    channel->counter = 0u;
    channel->level = p1;
    channel->session_level = p1;
    channel->next_level = p1;
    channel->response_due = false;
    channel->rmac_session = false;
    channel->state = URDOS_SCP03_OPEN;
    return URDOS_SW_OK;
}

urdos_sw urdos_scp03_unwrap(urdos_scp03 *channel, uint8_t *apdu, size_t *len)
{
    uint8_t header[HEADER];
    uint8_t mac[URDOS_SCP03_BLOCK];
    size_t lc;
    size_t data_len;
    bool with_le;

    if (channel->state == URDOS_SCP03_NONE) {
        /* Clause 5.6: no security verification; the application applies its own rules. */
        return URDOS_SW_OK;
    }
    if (channel->state == URDOS_SCP03_INITIATED) {
        /* Not yet fully initiated: NO_SECURITY_LEVEL (clause 5.5). The command that came instead of EXTERNAL
         * AUTHENTICATE ends the initiation (clause 5.2), so that a later one finds no INITIALIZE UPDATE before it. */
        urdos_scp03_terminate(channel);
        return URDOS_SW_OK;
    }
    if (channel->state != URDOS_SCP03_OPEN) {
        /* Clause 5.6: aborted during the same Application Session, a security error for every command. */
        *len = 0u;
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* A level BEGIN or END R-MAC SESSION set is in force from the command after it, wrapped response or not. */
    channel->level = channel->next_level;
    if ((channel->level & URDOS_SCP03_C_MAC) == 0u) {
        /* Table 7-6, "no secure messaging expected": AUTHENTICATED asks nothing of a command (clause 5.6). */
        channel->response_due = true;
        return URDOS_SW_OK;
    }
    /* Clause 5.6: checked by the level, whatever the class says of secure messaging. A command that has no room
     * for a C-MAC, or whose Lc is not its length with or without an Le, does not match the level. */
    if (apdu == NULL || *len < HEADER) {
        *len = 0u;
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    lc = apdu[4];
    with_le = *len == HEADER + lc + 1u;
    if (lc < MAC_LEN(channel) || (*len != HEADER + lc && !with_le)) {
        *len = 0u;
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    data_len = lc - MAC_LEN(channel);
    /* Clause 6.2.6: the counter counts every command of the session, ciphered or not, from 1. One that would
     * repeat an ICV ends the session instead. */
    if (channel->counter == UINT32_MAX) {
        *len = 0u;
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    channel->counter++;
    /* Clause 6.2.4: over the MAC chaining value, the header with the modified class and Lc as received, and the data
     * field, ciphered or not; Le is not part of it. */
    memcpy(header, apdu, HEADER);
    header[0] = mac_class(apdu[0]);
    if (!chained_mac(channel->s_mac, channel->key_len, channel->chaining, header, HEADER, &apdu[HEADER], data_len, mac)
        || !urdos_same_octets(mac, &apdu[HEADER + data_len], MAC_LEN(channel))) {
        urdos_wipe(mac, sizeof(mac));
        *len = 0u;
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    memcpy(channel->chaining, mac, URDOS_SCP03_BLOCK);
    urdos_wipe(mac, sizeof(mac));
    if ((channel->level & URDOS_SCP03_C_DECRYPTION) != 0u && data_len != 0u) {
        /* Clause 6.2.6: no encryption without a data field; else whole blocks, and the padding of GPCS Annex B.2.3
         * at their end: '80' and zeroes up to the block. */
        if (!decipher_command(channel, &apdu[HEADER], data_len)) {
            *len = 0u;
            return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
        }
        while (data_len != 0u && apdu[HEADER + data_len - 1u] == 0x00u) {
            data_len--;
        }
        if (data_len == 0u || apdu[HEADER + data_len - 1u] != 0x80u || lc - MAC_LEN(channel) - data_len >= URDOS_SCP03_BLOCK) {
            urdos_wipe(apdu, *len);
            *len = 0u;
            return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
        }
        data_len--;
    }
    /* The plain command: a header alone, with Le, with Lc and data, or with both (the four cases of ISO/IEC 7816-4). */
    apdu[0] = plain_class(apdu[0]);
    if (data_len != 0u) {
        apdu[4] = (uint8_t)data_len;
        if (with_le) {
            apdu[HEADER + data_len] = apdu[HEADER + lc];
        }
        *len = HEADER + data_len + (with_le ? 1u : 0u);
    } else {
        if (with_le) {
            apdu[4] = apdu[HEADER + lc];
        }
        *len = with_le ? HEADER : HEADER - 1u;
    }
    channel->response_due = true;
    return URDOS_SW_OK;
}

urdos_sw urdos_scp03_unwrap_whole(urdos_scp03 *channel, uint8_t header[4], uint8_t *buf, size_t *len)
{
    uint8_t mac[URDOS_SCP03_BLOCK];
    uint8_t *data = &buf[URDOS_SCP03_WHOLE_HEAD];
    size_t whole = *len;
    size_t data_len;
    size_t at;

    *len = 0u;
    if (channel->state != URDOS_SCP03_OPEN) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    channel->level = channel->next_level;
    if ((channel->level & URDOS_SCP03_C_MAC) == 0u || whole < MAC_LEN(channel) || whole > URDOS_SCP03_WHOLE_MAX ||
        channel->counter == UINT32_MAX) {
        urdos_wipe(data, whole);
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    data_len = whole - MAC_LEN(channel);
    channel->counter++;
    /*
     * The message under the MAC laid out in the head, right before the data field: the chaining value, the header with
     * the modified class, the length on one octet up to 255 and on three ('00' and two) above.
     */
    at = (whole > LC_MAX) ? 0u : 2u;
    memcpy(&buf[at], channel->chaining, URDOS_SCP03_BLOCK);
    buf[at + 16u] = mac_class(header[0]);
    memcpy(&buf[at + 17u], &header[1], 3u);
    if (whole > LC_MAX) {
        buf[20] = 0x00u;
        buf[21] = (uint8_t)(whole >> 8);
        buf[22] = (uint8_t)whole;
    } else {
        buf[22] = (uint8_t)whole;
    }
    if (!urdos_aes_cmac(channel->s_mac, channel->key_len, &buf[at], URDOS_SCP03_WHOLE_HEAD - at + data_len, mac, sizeof(mac)) ||
        !urdos_same_octets(mac, &data[data_len], MAC_LEN(channel))) {
        urdos_wipe(mac, sizeof(mac));
        urdos_wipe(buf, URDOS_SCP03_WHOLE_HEAD + whole);
        return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    memcpy(channel->chaining, mac, URDOS_SCP03_BLOCK);
    urdos_wipe(mac, sizeof(mac));
    urdos_wipe(&data[data_len], MAC_LEN(channel));
    if ((channel->level & URDOS_SCP03_C_DECRYPTION) != 0u && data_len != 0u) {
        uint8_t *icv = &buf[URDOS_SCP03_WHOLE_HEAD - URDOS_SCP03_BLOCK];
        bool ok = data_len % URDOS_SCP03_BLOCK == 0u;

        /* Clause 6.2.6 over the whole field: the ICV, the encryption of the counter block, in the head before the
         * ciphertext, and the two deciphered from a chaining value of zeroes, the field chained to the ICV. */
        if (ok) {
            counter_block(channel, false, icv);
            ok = urdos_aes_cbc(channel->s_enc, channel->key_len, false, icv, URDOS_SCP03_BLOCK, icv) &&
                 urdos_aes_cbc(channel->s_enc, channel->key_len, true, icv, URDOS_SCP03_BLOCK + data_len, icv);
        }
        urdos_wipe(buf, URDOS_SCP03_WHOLE_HEAD);
        while (ok && data_len != 0u && data[data_len - 1u] == 0x00u) {
            data_len--;
        }
        if (!ok || data_len == 0u || data[data_len - 1u] != 0x80u || whole - MAC_LEN(channel) - data_len >= URDOS_SCP03_BLOCK) {
            urdos_wipe(data, whole);
            return abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
        }
        data_len--;
        urdos_wipe(&data[data_len], whole - MAC_LEN(channel) - data_len);
    }
    urdos_wipe(buf, URDOS_SCP03_WHOLE_HEAD);
    header[0] = plain_class(header[0]);
    channel->response_due = true;
    *len = data_len;
    return URDOS_SW_OK;
}

/* Clause 6.2.5: "All status words except '9000' and warning status words (i.e. '62xx' and '63xx') shall be interpreted
 * as error status words." */
static bool protected_status(urdos_sw sw)
{
    return sw == URDOS_SW_OK || (sw & 0xFF00u) == 0x6200u || (sw & 0xFF00u) == 0x6300u;
}

urdos_scp03_step urdos_scp03_command(urdos_scp03 *channel, bool c_mac_required, uint8_t *apdu, size_t *len, urdos_sw *sw)
{
    *sw = URDOS_SW_OK;
    /* TS 102 221 v18.4 Table 10.2: every case of a command has the header CLA INS P1 P2; anything shorter is no
     * command this function routes, and goes to unwrap, which judges it by the level. */
    if (apdu != NULL && *len >= 4u) {
        /* TS 102 221 v18.4 Table 10.5: GET RESPONSE in '0X', '4X' or '6X'. Amendment D Tables 7-2 and 7-5 give
         * INITIALIZE UPDATE '80'-'83' and EXTERNAL AUTHENTICATE '84'-'87' and refer to GPCS v2.4 clause 11.1.4, whose
         * Tables 11-11 and 11-12 make a GlobalPlatform command '8X', 'CX' or 'EX' (b5 clear), the channels 4 to 19 in
         * the last two: every class of a GlobalPlatform command routes them here, and the command judges its own. */
        urdos_cla_group group = urdos_cla_decode(apdu[0]).group;
        bool globalplatform = group == URDOS_CLA_GROUP_PROPRIETARY;

        /* TS 102 221 v18.4 clause 7.3.1.1.4: over T=0 the response of a case 4 command is fetched with a GET
         * RESPONSE the transport layer of the terminal sends. It is no command of the session, carries no C-MAC and
         * is not counted: the transport answers it from what waits, and the session is as it was. */
        if (group == URDOS_CLA_GROUP_INTERINDUSTRY && apdu[1] == urdos_ins_rows[URDOS_CMD_GET_RESPONSE].ins) {
            return URDOS_SCP03_STEP_TRANSPORT;
        }
        /* Clause 7.1.1.1: "At any time during a current Secure Channel, the INITIALIZE UPDATE command can be issued",
         * so it never goes through the checks of a session. CIC v2.1 clause 5.7.2: a session that is open is reset by
         * it, and "If this command is rejected, whatever the reason, then the Secure Channel Session shall be
         * terminated": whatever the owner finds in the command, the session there was has ended here. */
        if (globalplatform && apdu[1] == URDOS_SCP03_INS_INITIALIZE_UPDATE) {
            urdos_scp03_terminate(channel);
            return URDOS_SCP03_STEP_INITIALIZE_UPDATE;
        }
        /*
         * A102: GP Amendment F v1.2 clause 6.6.1, INTERNAL AUTHENTICATE "terminates an ongoing secure channel
         * session (whichever secure channel protocol is currently used)": as INITIALIZE UPDATE, the owner's.
         */
        if (globalplatform && apdu[1] == INS_INTERNAL_AUTHENTICATE) {
            urdos_scp03_terminate(channel);
            return URDOS_SCP03_STEP_INITIALIZE_UPDATE;
        }
        /*
         * A102: GP Amendment F v1.2 Table 6-16, MUTUAL AUTHENTICATE "is the same as for EXTERNAL AUTHENTICATE ...
         * However, the P2 value, which is set to '00' for SCP02 and SCP03, is always different for SCP11", and it
         * "terminates an ongoing secure channel session" (clause 6.5.1): the owner's, as INITIALIZE UPDATE.
         */
        if (globalplatform && apdu[1] == URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE && apdu[3] != 0x00u) {
            urdos_scp03_terminate(channel);
            return URDOS_SCP03_STEP_INITIALIZE_UPDATE;
        }
        if (globalplatform && apdu[1] == URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE) {
            /* CIC v2.1 clause 5.4.2.1: "If the card is in Life Cycle State SECURED or CARD_LOCKED, then this
             * parameter shall indicate a security level of C_MAC or higher [...]. If not, a response of '6985' shall
             * be returned." Of Table 7-6 only '00' is below C-MAC; any other P1 is the command's own to judge. */
            if (c_mac_required && apdu[2] == 0x00u) {
                *sw = refuse_authentication(channel, URDOS_SW_CONDITIONS_NOT_SATISFIED);
            } else {
                *sw = urdos_scp03_external_authenticate(channel, apdu, *len);
            }
            *len = 0u;
            return URDOS_SCP03_STEP_ANSWERED;
        }
    }
    *sw = urdos_scp03_unwrap(channel, apdu, len);
    return (*sw == URDOS_SW_OK) ? URDOS_SCP03_STEP_COMMAND : URDOS_SCP03_STEP_ANSWERED;
}

size_t urdos_scp03_response_room(const urdos_scp03 *channel, size_t cap)
{
    if (channel->state != URDOS_SCP03_OPEN || (channel->level & URDOS_SCP03_R_MAC) == 0u) {
        return cap;
    }
    /* GPCS clause 11.1.5: 256 octets of response data at most, the R-MAC among them. */
    if (cap > URDOS_SCP03_RESPONSE_MAX) {
        cap = URDOS_SCP03_RESPONSE_MAX;
    }
    if (cap < MAC_LEN(channel)) {
        return 0u;
    }
    cap -= MAC_LEN(channel);
    if ((channel->level & URDOS_SCP03_R_ENCRYPTION) == 0u) {
        return cap;
    }
    if (cap > CIPHER_MAX) {
        cap = CIPHER_MAX;
    }
    /* Whole blocks, one octet of them at least the padding (GPCS Annex B.2.3). */
    return (cap < URDOS_SCP03_BLOCK) ? 0u : cap / URDOS_SCP03_BLOCK * URDOS_SCP03_BLOCK - 1u;
}

bool urdos_scp03_wrap(urdos_scp03 *channel, uint8_t *data, size_t *len, size_t cap, urdos_sw sw)
{
    uint8_t status[2];
    uint8_t mac[URDOS_SCP03_BLOCK];
    uint8_t level;
    size_t given = (*len < cap) ? *len : cap;
    size_t n = *len;
    bool failed = false;
    bool ok;

    if (channel->state != URDOS_SCP03_OPEN || !channel->response_due) {
        /* No session, or the response of INITIALIZE UPDATE or of EXTERNAL AUTHENTICATE, which returns no R-MAC
         * (clause 6.2.5). */
        return true;
    }
    level = channel->level;
    channel->response_due = false;
    channel->level = channel->next_level;
    if ((level & URDOS_SCP03_R_MAC) == 0u) {
        return true;
    }
    /* Clause 6.2.5: everything but '9000', '62xx' and '63xx' is an error status word, returned alone. What the
     * command left as response data was to leave the card protected or not at all: it does not stay in the buffer. */
    if (!protected_status(sw)) {
        if (data != NULL) {
            urdos_wipe(data, given);
        }
        *len = 0u;
        return true;
    }
    /* GPCS clause 11.1.5: 256 octets of response data at most, the R-MAC among them. */
    if (cap > URDOS_SCP03_RESPONSE_MAX) {
        cap = URDOS_SCP03_RESPONSE_MAX;
    }
    ok = n <= cap && data != NULL;
    if (ok && (level & URDOS_SCP03_R_ENCRYPTION) != 0u && n != 0u) {
        /* Clause 6.2.7: no encryption without response data; else padded as GPCS Annex B.2.3 has it and ciphered. */
        size_t padded = (n / URDOS_SCP03_BLOCK + 1u) * URDOS_SCP03_BLOCK;

        ok = padded <= CIPHER_MAX && padded <= cap;
        if (ok) {
            data[n] = 0x80u;
            memset(&data[n + 1u], 0, padded - n - 1u);
            ok = encipher_response(channel, data, padded);
            failed = !ok;
            n = padded;
        }
    }
    ok = ok && cap - n >= MAC_LEN(channel);
    if (ok) {
        /* Clause 6.2.5: over the MAC chaining value, the response data as it is sent and the status bytes, under
         * S-RMAC; its eight most significant octets follow the data. */
        status[0] = (uint8_t)(sw >> 8);
        status[1] = (uint8_t)sw;
        ok = chained_mac(channel->s_rmac, channel->key_len, channel->chaining, data, n, status, sizeof(status), mac);
        failed = !ok;
    }
    if (ok) {
        memcpy(&data[n], mac, MAC_LEN(channel));
        *len = n + MAC_LEN(channel);
    } else {
        /* What could not be protected is not sent. A response that has no room is the owner's to answer with an
         * error status, and the session goes on: clause 5.6 aborts for a command, never for a response. Only the
         * cipher failing ends it, since nothing after that can be trusted to be protected. */
        if (data != NULL) {
            urdos_wipe(data, given);
        }
        *len = 0u;
        if (failed) {
            (void)abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
        }
    }
    urdos_wipe(mac, sizeof(mac));
    return ok;
}

size_t urdos_scp03_response_room_long(const urdos_scp03 *channel, size_t cap)
{
    if (channel->state != URDOS_SCP03_OPEN || (channel->level & URDOS_SCP03_R_MAC) == 0u) {
        return cap;
    }
    if (cap < MAC_LEN(channel)) {
        return 0u;
    }
    cap -= MAC_LEN(channel);
    if ((channel->level & URDOS_SCP03_R_ENCRYPTION) == 0u) {
        return cap;
    }
    /* Whole blocks, one octet of them at least the padding (GPCS v2.4 clause B.2.3). */
    return (cap < URDOS_SCP03_BLOCK) ? 0u : cap / URDOS_SCP03_BLOCK * URDOS_SCP03_BLOCK - 1u;
}

/*
 * GPCS v2.4 clause 11.1.5.2: for a response that is chained with '61xx' and GET RESPONSE "the R-MAC (if requested)
 * shall be computed over the non-segmented response data and shall be appended only to the response of the last GET
 * RESPONSE command of the sequence. In the same manner, response data field encryption (if requested) shall be
 * performed over the non-segmented response data field." One message of any length for the tree's CMAC and its CBC,
 * so both run in the caller's buffer, with a block in front of the data that holds the counter block (ciphered, it is
 * the ICV) and then the MAC chaining value: urdos/bsp.h does the same for a segment.
 */
bool urdos_scp03_wrap_long(urdos_scp03 *channel, uint8_t *buffer, size_t *len, size_t cap, urdos_sw sw)
{
    uint8_t mac[URDOS_SCP03_BLOCK];
    uint8_t *data = (buffer != NULL) ? &buffer[URDOS_SCP03_HEAD] : NULL;
    uint8_t level;
    size_t given = (*len < cap) ? *len : cap;
    size_t n = *len;
    size_t padding = 0u;
    bool ok;

    if (channel->state != URDOS_SCP03_OPEN || !channel->response_due) {
        return true;
    }
    level = channel->level;
    channel->response_due = false;
    channel->level = channel->next_level;
    if ((level & URDOS_SCP03_R_MAC) == 0u) {
        return true;
    }
    /* Clause 6.2.5, as urdos_scp03_wrap has it. */
    if (!protected_status(sw)) {
        if (data != NULL) {
            urdos_wipe(data, given);
        }
        *len = 0u;
        return true;
    }
    if ((level & URDOS_SCP03_R_ENCRYPTION) != 0u && n != 0u) {
        /* Clause 6.2.7 and GPCS v2.4 clause B.2.3: '80' and zeroes up to the block, 1 to 16 octets. */
        padding = URDOS_SCP03_BLOCK - n % URDOS_SCP03_BLOCK;
    }
    if (data == NULL || n > cap || cap - n < padding || cap - n - padding < MAC_LEN(channel)) {
        /* No room: not sent, and the session goes on (see urdos_scp03_wrap). */
        if (data != NULL) {
            urdos_wipe(data, given);
        }
        *len = 0u;
        return false;
    }
    ok = true;
    if (padding != 0u) {
        data[n] = 0x80u;
        memset(&data[n + 1u], 0, padding - 1u);
        n += padding;
        /* Ciphered from a chaining value of zeroes, the counter block comes out as the ICV and the data chained to it. */
        counter_block(channel, true, buffer);
        ok = urdos_aes_cbc(channel->s_enc, channel->key_len, false, buffer, URDOS_SCP03_HEAD + n, buffer);
    }
    if (ok) {
        /* Clause 6.2.5: the MAC chaining value, the response data as it is sent and the status bytes, which lie for
         * the computation where the R-MAC then goes. */
        memcpy(buffer, channel->chaining, URDOS_SCP03_HEAD);
        data[n] = (uint8_t)(sw >> 8);
        data[n + 1u] = (uint8_t)sw;
        ok = urdos_aes_cmac(channel->s_rmac, channel->key_len, buffer, URDOS_SCP03_HEAD + n + 2u, mac, sizeof(mac));
    }
    /* The ICV or the chaining value was in it. */
    urdos_wipe(buffer, URDOS_SCP03_HEAD);
    if (ok) {
        memcpy(&data[n], mac, MAC_LEN(channel));
        *len = n + MAC_LEN(channel);
    } else {
        urdos_wipe(data, n);
        *len = 0u;
        (void)abort_session(channel, URDOS_SW_SECURITY_NOT_SATISFIED);
    }
    urdos_wipe(mac, sizeof(mac));
    return ok;
}

urdos_sw urdos_scp03_begin_rmac(urdos_scp03 *channel, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t session = channel->session_level;

    /* Clause 7.1.3.1: only within a secure channel; GP Amendment F v1.2 clause 4.4: "Changing of the Security
     * Level with the commands BEGIN or END R-MAC SESSION defined in [Amd D] shall not be supported by SCP11". */
    if (channel->state != URDOS_SCP03_OPEN || channel->protocol == SCP11_PROTOCOL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 7-9: '10' and '30'. Table 7-10: '01'. */
    if ((p1 != URDOS_SCP03_R_MAC && p1 != (URDOS_SCP03_R_MAC | URDOS_SCP03_R_ENCRYPTION)) || p2 != BEGIN_RMAC_P2
        || !offered(channel->i, p1)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Clause 7.1.3.5: an LV coded 'data' the card does not interpret; Table 7-8 allows no data field at all. */
    if (len != 0u && (data == NULL || len != 1u + (size_t)data[0])) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 7.1.3.7, its four cases in their order, without aborting the secure channel. */
    if ((session & URDOS_SCP03_R_ENCRYPTION) != 0u || (p1 == URDOS_SCP03_R_MAC && (session & URDOS_SCP03_R_MAC) != 0u)
        || (session & URDOS_SCP03_C_MAC) == 0u || (p1 != URDOS_SCP03_R_MAC && (session & URDOS_SCP03_C_DECRYPTION) == 0u)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 7.1.3.1 leaves a second BEGIN without an END to the implementation: refused, nothing changed. */
    if (channel->rmac_session) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 7.1.3.3: for the responses after this command's own. */
    channel->next_level = (uint8_t)(session | p1);
    channel->rmac_session = true;
    return URDOS_SW_OK;
}

urdos_sw urdos_scp03_end_rmac(urdos_scp03 *channel, uint8_t p1, uint8_t p2, size_t len)
{
    if (channel->state != URDOS_SCP03_OPEN || !channel->rmac_session || channel->protocol == SCP11_PROTOCOL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 7.1.4.3 and Table 7-12. */
    if (p1 != END_RMAC_P1 || p2 != END_RMAC_P2) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Table 7-11: the data field holds a C-MAC and nothing else. */
    if (len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 7.1.4.1: back to the level of EXTERNAL AUTHENTICATE, after the response that returns the R-MAC
     * (clause 7.1.4.6). */
    channel->next_level = channel->session_level;
    channel->rmac_session = false;
    return URDOS_SW_OK;
}

bool urdos_scp03_decrypt_sensitive(const urdos_scp03_keys *keys, uint8_t *data, size_t len)
{
    /* Clause 6.2.8: AES CBC under Key-DEK with the ICV set to zero, the exact opposite of the encryption. */
    if (!key_set_usable(keys) || data == NULL || len == 0u || len % URDOS_SCP03_BLOCK != 0u) {
        return false;
    }
    /* A424: Key-DEK masked. */
    return urdos_mask_aes_cbc(keys->dek, keys->len, true, data, len, data);
}
