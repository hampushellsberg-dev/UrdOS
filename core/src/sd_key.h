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
 * UrdOS: the keys of a security domain as PUT KEY and STORE DATA bring them (core/src/sd_key.c): the checks
 * both commands share (CIC v2.1 clause 5.14.4: "following the same requirements as those described in
 * section 5.11.2 for the PUT KEY command") and the one place a key that is no key set's is kept or replaced.
 */
#ifndef URDOS_SD_KEY_H
#define URDOS_SD_KEY_H

#include "internal.h"
#include "urdos/sd.h"
#include "urdos/sd_perso.h"

/*
 * Whether the components of a record form a key of GPCS v2.4 clause 11.8.2.3 and are one by the crypto library: an AES
 * key (one '88' of 16, 24 or 32 octets), an RSA public key ('A1', 'A0', Table 11-75), an RSA private key in exponent
 * form ('A1' or 'A2', 'A3', Table 11-76) or CRT form ('A4' to 'A8', Table 11-77), an ECC public or private key with a
 * key parameter reference ('B0' or 'B1', 'F0', Table 11-73). '6A80' for any other, '6F00' when the library had no
 * memory to tell.
 */
urdos_sw urdos_sd_key_check(const urdos_sd_record *record);

/*
 * The attributes against the domain (GPCS v2.4 clause 11.11.4: "the recipient Security Domain shall check that the
 * indicated Key Purpose is supported by the SD (e.g. that the indicated SCP is supported by the SD or that the privilege
 * required for the indicated feature (e.g. Token Verification) is set for the SD)"; "If the Key Purpose is absent ...
 * Key Purpose Details shall be absent"), and the access condition against Table 11-19. '6A80' when they do not hold.
 */
urdos_sw urdos_sd_key_attributes_check(const urdos_sd *sd, uint8_t version, const urdos_sd_key_attributes *attr);

/* The default access condition of a key created without one (GPCS v2.4 clause 11.1.10): '00' for a secure channel's, '01' for any other. */
uint8_t urdos_sd_key_default_access(uint8_t version);

/* How a key record goes in. */
typedef enum {
    URDOS_SD_KEEP_ADD = 0,  /* PUT KEY with P1 '00': "the new KVN/KID does not identify a key already present" */
    URDOS_SD_KEEP_REPLACE,  /* PUT KEY with P1 a version: the key of `old_version` replaced, perhaps under another version */
    URDOS_SD_KEEP_UPSERT    /* STORE DATA: "does not identify a key present ... a new key ... Otherwise ... replaced" */
} urdos_sd_keep_mode;

/*
 * A key record into the domain under the rules of GPCS v2.4 clauses 11.8.2.3.3 and 11.11.4: a replacement keeps every
 * component's type and length and (when the replaced key has one) its Key Purpose and details, '6A80' otherwise; the
 * attributes not given are the replaced key's ('access_given'); a key that is not there for REPLACE, '6A88'; a new key
 * with no room, '6A84'; a storage that fails dooms the transaction, '6581'. Written last, after every check.
 */
urdos_sw urdos_sd_record_keep(urdos_card *card, urdos_fs *fs, uint8_t domain, urdos_sd_record *record, bool access_given,
                              urdos_sd_keep_mode mode, uint8_t old_version);

/* The same for an AES key of a key set's version ('01' to '0F', '11', '30' to '3F'), one key into its set. */
urdos_sw urdos_sd_keyset_keep(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, const urdos_sd_key *key,
                              bool access_given);

/* Whether a key set holds its three AES keys (a complete Secure Channel Key Set of SCP03, Amendment D v1.1.2 Table 6-1). */
bool urdos_sd_keyset_complete(const urdos_sd_keyset *set);

/*
 * The Default Key Set's mark ('7F0D', urdos/sd.h) after a complete SCP03 set was loaded at `target`, moved there from
 * `old` (0 for a set new or completed): CIC v2.1 clauses 3.2.5.4 and 3.3.5.4. '6581' with the transaction doomed when
 * the store cannot be written.
 */
urdos_sw urdos_sd_default_follows(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t old, uint8_t target);

/* The mark cleared when the set at `version` it names was deleted whole (CIC v2.1 clause 3.2.5.4); '6581' as above. */
urdos_sw urdos_sd_default_forget(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t version);

/*
 * SCP03D-03: GP Amendment D v1.1.2 clause 6.1 (page 22), "When loaded to the card, these keys should be
 * encrypted with a key of same or higher strength. The card issuer may require that this recommendation
 * be enforced depending on its security policy": with the platform's URDOS_PLATFORM_KEY_DEK_POLICY at
 * 1, an AES key of `key_len` octets deciphered by the Key-DEK (key '03') of `dek_version` of the
 * transport's key domain is refused when that DEK is shorter ('6A80', GPCS v2.4 Table 11-78 "Wrong
 * data": the table has no status of its own for it); URDOS_SW_OK otherwise, the policy off or absent, a
 * key of another type, or a DEK the card does not read here (the transport then refuses it itself).
 */
urdos_sw urdos_sd_dek_strength(const urdos_card *card, const urdos_sd_call *call, uint8_t dek_version, uint8_t key_type, size_t key_len);

/*
 * CIC-02: CIC v2.1 clause 3.3.2 (page 30), "If tag '84' was not provided during installation, then as soon as
 * these minimum requirements are met, the Security Domain is automatically transitioned to the PERSONALIZED
 * state": after a PUT KEY or a STORE DATA that kept keys, a domain the card installed by INSTALL without '84'
 * (urdos_sd_install_auto_personalized), SELECTABLE, that now meets the minimum (urdos_sd_own_state_check) is
 * written PERSONALIZED in the same transaction; a storage that refuses dooms it ('6581'). URDOS_SW_OK otherwise:
 * a profile's domain has its lifeCycleState ("none of GlobalPlatform's Automatic Transition mechanisms apply",
 * TCA v3.4.1 page 62). On the platform the domains a SEMS script made under the ISD-A (urdos_sd_platform_ssd),
 * after the SEMS commands that keep keys in them; the ISD-A and the card's own platform domains are never moved.
 */
urdos_sw urdos_sd_auto_personalize(urdos_card *card, bool platform, uint8_t domain);

/* GPCS v2.4 Annex B.8: the first three octets of the AES encryption of sixteen octets '01', compared in constant time. */
bool urdos_sd_aes_kcv_holds(const uint8_t *key, size_t len, const uint8_t kcv[3]);
/*
 * A PSK TLS key's Key Check Value (GP Amendment B v1.2 clause 3.9): by `algorithm` '10' or '11' of Table
 * 3-14's tag '85' (0, absent: '10', the only one PUT KEY's Table 3-13 has), through urdos_scp81_kcv.
 */
bool urdos_sd_psk_kcv_holds(const uint8_t *key, size_t len, uint8_t algorithm, const uint8_t kcv[3]);
/*
 * A key of a domain's SCP81 key set (KVN '40' to '4F'): the PSK TLS key or the DEK, its type and
 * value, for the domain itself (its Key Access, urdos_sd_record_for_holder). The `key` member of
 * urdos_scp81_store (urdos/scp81.h); false for none, another version, or more than `cap` octets.
 */
/*
 * A domain's SD Administration Session Parameters '85' (as the Data Store keeps them, core/src/sd.c
 * scp81_parameters) or its DNS Resolution Parameters 'F4': the `parameters` member of urdos_scp81_store.
 */
bool urdos_sd_scp81_parameters(const urdos_card *card, uint8_t domain, uint8_t tag, uint8_t *out, uint16_t cap, uint16_t *len);
bool urdos_sd_scp81_key(const urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out, uint8_t cap,
                        uint8_t *len);

/*
 * STORE DATA processed by the domain itself (core/src/sd_perso.c): what it writes to and what deciphers its secrets.
 * `call` is the transport's (its Key-DEK, its level); NULL for the profile package, whose values come in clear (TCA
 * v3.4.1 clauses 8.6.4 and 8.7.3: "The content shall not be encrypted", "encryption shall not be used").
 */
typedef struct {
    urdos_card *card; /* NULL in the package: a storage failure is then the installation's */
    urdos_fs *fs;
    uint8_t domain;
    bool issuer;  /* the profile's MNO-SD (its ISD, TCA v3.4.1 clause 8.6.2) */
    bool platform;
    const urdos_fs *other_fs; /* the file system whose domains' AIDs a changed AID must not take as well, or NULL */
    const urdos_sd_call *call;
    /*
     * A101: the response data a STORE DATA may give (GP Amendment A v1.2 Table 3-33), where it goes and its room
     * (NULL: none can be given), and whether P1 b1 asked for it (GPCS v2.4 Table 11-89: "ISO case 4 command").
     */
    uint8_t *out;
    size_t out_room;
    size_t *out_len;
    bool case4;
} urdos_sd_perso_target;

/*
 * One STORE DATA command's data field in the sequence `ctx` keeps (P1 as GPCS v2.4 Table 11-89 codes it): its DGIs (or
 * BER-TLV objects) processed, the sequence ended at the last block. Every check before anything is written, except
 * keys whose components are all there, which "may not be rolled back" (clause 11.11.4).
 */
urdos_sw urdos_sd_perso_data(urdos_sd_perso *ctx, const urdos_sd_perso_target *t, uint8_t p1, const uint8_t *data, size_t len);

/*
 * The X-macro of the DGIs the domain takes (GPCS v2.4 clause 11.11 Tables 11-91 to 11-105, clause 11.11.4.3,
 * CIC v2.1 clause 5.14.3; GP Amendment A v1.2 Tables 3-16, 3-26 and clause 3.3.2's '7F21', Table 3-22's
 * '8010' of scenario #2.B, ciphered by PK.CASD.CT, not by Key-DEK), X(dgi, name, ciphered, component type,
 * taken): ciphered by the "Encrypt" column of each table; the component a key DGI fills (0 for none); taken:
 * false for the ECC curve parameters a domain may not be given here ('6A88', urdos/sd.h's key type table).
 */
#define URDOS_SD_DGI_TABLE(X)                                                  \
    X(0x00CFu, KEY_DIVERSIFICATION, false, 0x00u, true)                         \
    X(0x9F70u, LIFE_CYCLE_STATE, false, 0x00u, true)                            \
    X(0x0070u, TLV_DATA_OBJECTS, false, 0x00u, true)                            \
    X(0x7F0Du, DEFAULT_KEY_SET, false, 0x00u, true)                             \
    X(0x00B9u, KEY_INFORMATION, false, 0x00u, true)                             \
    X(0x8113u, SECRET_KEY, true, 0x88u, true)                                   \
    X(0x0010u, RSA_MODULUS, false, 0xA1u, true)                                 \
    X(0x0011u, RSA_PUBLIC_EXPONENT, false, 0xA0u, true)                         \
    X(0x8112u, RSA_PRIVATE_EXPONENT, true, 0xA3u, true)                         \
    X(0x8121u, RSA_CRT_PQ, true, 0xA6u, true)                                   \
    X(0x8122u, RSA_CRT_DQ1, true, 0xA8u, true)                                  \
    X(0x8123u, RSA_CRT_DP1, true, 0xA7u, true)                                  \
    X(0x8124u, RSA_CRT_Q, true, 0xA5u, true)                                    \
    X(0x8125u, RSA_CRT_P, true, 0xA4u, true)                                    \
    X(0x0030u, ECC_P, false, 0xB2u, false)                                      \
    X(0x0031u, ECC_A, false, 0xB3u, false)                                      \
    X(0x0032u, ECC_B, false, 0xB4u, false)                                      \
    X(0x0033u, ECC_G, false, 0xB5u, false)                                      \
    X(0x0034u, ECC_N, false, 0xB6u, false)                                      \
    X(0x0035u, ECC_K, false, 0xB7u, false)                                      \
    X(0x0036u, ECC_PUBLIC_KEY, false, 0xB0u, true)                              \
    X(0x8137u, ECC_PRIVATE_KEY, true, 0xB1u, true)                             \
    X(0x7F21u, CASD_CERTIFICATES, false, 0x00u, true)                           \
    X(0x00A6u, KEY_AGREEMENT_TEMPLATE, false, 0x00u, true)                      \
    X(0x7F49u, AP_EPHEMERAL_KEY, false, 0x00u, true)                            \
    X(0x8010u, ENCRYPTED_SECURE_CHANNEL_KEYS, true, 0x00u, true)
#define URDOS_SD_DGI_COUNT 26u

/* A row of the table by its DGI: false for a DGI the table does not have. */
typedef struct {
    uint16_t dgi;
    bool ciphered;
    uint8_t component;
    bool taken;
} urdos_sd_dgi_row;
bool urdos_sd_dgi_of(uint16_t dgi, urdos_sd_dgi_row *row);

#endif
