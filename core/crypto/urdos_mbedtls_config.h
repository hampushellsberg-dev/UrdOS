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
 * UrdOS: what is built of the pinned crypto library (vendor/README.md). A function is switched
 * on here in the change that first calls it, so that the cross build measures what the card uses.
 */
#ifndef URDOS_MBEDTLS_CONFIG_H
#define URDOS_MBEDTLS_CONFIG_H

/*
 * AES: the block cipher of Milenage (3GPP TS 35.206 v19 clause 4.2), and of the secured packet,
 * which deciphers with it in CBC mode and takes keys of 128, 192 and 256 bits (TS 102 225 v19
 * clause 5.1.2): so no MBEDTLS_AES_ONLY_128_BIT_KEY_LENGTH and no MBEDTLS_BLOCK_CIPHER_NO_DECRYPT.
 */
#define MBEDTLS_AES_C
/* Tables in flash, and the small set of them: RAM and flash are the scarce things on a card. */
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES
/*
 * Triple DES for the secured packets of TS 102 225 v18.0.0 clause 5.1.2 (KIc and KID b2 b1 '01', b4 b3 '01'
 * and '10') and the DAPs of a DES key (GPCS v2.4 clauses B.1 and C.3), as backward compatibility with
 * releases before v18.1.0 (register page UX-38). The card uses the DEA rounds alone (core/src/crypto_des.c);
 * single DES stays refused there. The cipher layer and PSA gain their DES entries with it.
 */
#define MBEDTLS_DES_C

/*
 * Random numbers: HMAC_DRBG with SHA-256 (NIST SP 800-90A r1 clause 10.1.2), instantiated from
 * a buffer and never reseeded by the library itself (core/src/crypto_random.c says from what).
 * The same generator is what the library's deterministic signatures need later.
 */
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA256_SMALLER
#define MBEDTLS_MD_C
#define MBEDTLS_HMAC_DRBG_C
/*
 * The message digest layer allocates its contexts. The card has no heap: the library's own
 * allocator works inside a fixed arena that the card hands it (core/src/crypto_random.c).
 */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C
/* How much of the arena is in use and how much ever was: the card checks the first, the size report prints the second. */
#define MBEDTLS_MEMORY_DEBUG

/*
 * The curves of the concealed identity (3GPP TS 33.501 v19.7 Annex C.3.4): Curve25519 for
 * profile A, secp256r1 for profile B, and the Diffie-Hellman primitive on both. The settings
 * below trade speed for memory: the smallest window for a point multiplication, no table of
 * multiples of the base point, numbers no longer than a P-256 computation needs.
 */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_WINDOW_SIZE 2
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#define MBEDTLS_MPI_WINDOW_SIZE 1
/*
 * Numbers as long as an RSA modulus of 2048 bits, the longest a
 * security domain takes (CIC v2.1 Table 4-2); the limit allocates nothing, the arena does. The card's TLS
 * 1.1 key and the 2048-bit MODP group of TS 102 484 v11.2's TLS_DHE_PSK (core/src/sc484_tls.c) are as long.
 */
#define MBEDTLS_MPI_MAX_SIZE 256
/*
 * SHA-512 (GPCS v2.4 B.3.2 and H.4.3), and in a library of their own (meson.build, urdos-crypto-rsa) RSA for the
 * keys of the security domains and GPCS v2.4 B.3's signature schemes (core/src/crypto_rsa.c), RSASSA-PKCS1-v1_5
 * (scheme 1, deprecated) and RSASSA-PSS (scheme 2), and SHA-1 ("The eUICC SHALL support SHA-1", SGP.22 v2.7
 * clause 2.4.11): kept out of the rest of the library, whose X.509 reading (core/src/rsp_pki.c, the TLS policy)
 * would otherwise read RSA keys and SHA-1 signatures it refuses unread. TLS 1.1 of RFC 4346 for TS 102 484 v11.2
 * clauses 6 and 7.2 (core/src/sc484_tls.c) takes the RSA of TLS_RSA_ and TLS_RSA_PSK_WITH_AES_128_CBC_SHA from
 * there, and MD5 with SHA-1 for its PRF (RFC 4346 clause 5) and record MAC, its HMACs its own on the two hashes
 * (md.c knows neither). Its Diffie-Hellman is on the bignum module: MBEDTLS_DHM_C would grow the TLS 1.2
 * client's configuration past what tls_client.c holds. SHA-1's other users take it from there too:
 * core/src/crypto_sha1.c (EAP-AKA, the SHA-1 hashValue) and the KCV of a PSK TLS key (through urdos_sha1).
 */
#define MBEDTLS_SHA512_C
#if defined(URDOS_MBEDTLS_RSA)
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_SHA1_C
#define MBEDTLS_MD5_C
#endif

/*
 * The certificates of an eIM's TLS server (core/src/tls_policy.c): one X.509 certificate read at a time and an
 * ECDSA signature verified under an issuer's key, on secp256r1 and brainpoolP256r1 (SGP.32 v1.3 clause 2.6.3.2).
 * Reading only: no writing of certificates, no PEM, no file system, no RSA, and no time source of the library's
 * own (MBEDTLS_HAVE_TIME_DATE stays off: the validity period is held to the time the terminal gave, by the
 * policy). MBEDTLS_ASN1_WRITE_C is there because the library's ECDSA module does not build without it
 * (include/mbedtls/check_config.h); the card writes no signature with it, and the linker drops what nothing calls.
 * The descriptions of certificates as text are left out (MBEDTLS_X509_REMOVE_INFO): nothing on a card reads them.
 */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_DP_BP256R1_ENABLED
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_REMOVE_INFO
/*
 * A107: the CRLs of the eIM's TLS CA, read one at a time by the policy (SGP.32 v1.3 clause 2.7.3: "means
 * for the IPAd to check the revocation status of this Certificate either through CRL or OCSP"; held of
 * the IPAe). Reading only, as for certificates; the library copies a CRL into the arena while it is read.
 */
#define MBEDTLS_X509_CRL_PARSE_C


/*
 * The IPAe's TLS client towards the eIM (core/src/tls_client.c): TLS 1.2 (SGP.32 v1.3 clause
 * 2.6.3 makes it the minimal version; 1.3 is a MAY of clause 2.6.3.2, below), the client
 * only, no renegotiation, no session tickets or resumption over TLS (a full handshake per
 * session); the DTLS session to an eIM resumes (below, MBEDTLS_SSL_SESSION_TICKETS).
 */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
/* The one key exchange of the two suites clause 2.6.3.2 makes mandatory for TLS 1.2: ECDHE with an ECDSA certificate. */
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
/*
 * Those two suites and no other (RFC 5289 clause 3: {0xC0,0x2B} and {0xC0,0x2C}); the list also keeps the library's
 * suite table to them. AES-256-GCM-SHA384 brings GCM, the cipher layer and SHA-384 (its PRF, RFC 5289 clause 3.2).
 */
#define MBEDTLS_SSL_CIPHERSUITES MBEDTLS_TLS1_3_AES_128_GCM_SHA256, MBEDTLS_TLS1_3_AES_256_GCM_SHA384, \
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, \
    MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256, MBEDTLS_TLS_PSK_WITH_NULL_SHA256
/*
 * SCP81 (GP Amendment B v1.2 clause 3.3.2, Table 3-2), the PSK key exchange and the two suites of
 * TLS 1.2, TLS_PSK_WITH_AES_128_CBC_SHA256 {0x00,0xAE} and TLS_PSK_WITH_NULL_SHA256
 * {0x00,0xB0} (RFC 5487 clause 3.2), which bring the CBC mode and the NULL cipher. (The MBEDTLS_SHA1_C for
 * the Key Check Value is the RSA library's: core/src/scp81.c takes urdos_sha1.)
 */
#define MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_CIPHER_NULL_CIPHER
/*
 * SCP81's TLS 1.3 "(operated in PSK mode)" of Table 3-2, on the IPAe's TLS 1.3 (below): TLS_AES_128_GCM_SHA256
 * and TLS_AES_128_CCM_SHA256 (RFC 8446 Appendix B.4), the external PSK of the SCP81 key set with the psk_ke mode
 * of RFC 8446 clause 4.2.9 (no key share: the session's random numbers stay the ClientHello's). The IPAe's client
 * offers no PSK, so its ClientHello carries no PSK extension (the library writes them only for a PSK to offer).
 */
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#define MBEDTLS_CCM_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_SMALLER
/* Server name sent (RFC 6066 clause 3), maximum fragment length offered (clause 4), extended master secret (RFC 7627). */
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
/* A fatal alert naming the cause on every failure (RFC 5246 clause 7.2.2). */
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
/*
 * The record buffers: a record of up to 4096 octets of plaintext in and of
 * 1024 out. The maximum fragment length the client offers (RFC 6066
 * clause 4) is the lesser, 2^10; the 4096 serve a server that does not accept it.
 */
#define MBEDTLS_SSL_IN_CONTENT_LEN 4096
#define MBEDTLS_SSL_OUT_CONTENT_LEN 1024
/*
 * The server's chain is checked by the card's certificate policy in a step of its own between the
 * Certificate and the ServerKeyExchange: the library verifies nothing itself (it would verify the
 * signatures of the chain a second time) and has to keep the chain it read until that step.
 */
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
/*
 * Elliptic curve work that stops after a budget and goes on at the next call (the verification of the
 * ServerKeyExchange's signature and both point multiplications of the key exchange), so that one step of the client is
 * a bounded slice, the next one at the IPAe's next turn (no MORE TIME). Only a caller with a restart
 * context is ever stopped: the card's other users of the curves pass none and are unchanged.
 */
#define MBEDTLS_ECP_RESTARTABLE

/*
 * TLS 1.3 (RFC 8446), a MAY of SGP.32 v1.3 clause 2.6.3.2, with the two suites that clause makes SHALL for it,
 * TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384 (RFC 8446 clause B.4), (EC)DHE only (no PSK, no early data, no
 * tickets), no middlebox compatibility mode. The library's 1.3 needs its PSA crypto core (HKDF, the key shares,
 * the AEAD), whose random numbers are the card's (MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG, core/src/tls_client.c).
 */
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
#define MBEDTLS_HKDF_C
/* RFC 8449: the most the client takes in one record, its input buffer, told to a 1.3 server (core/src/tls_client.c). */
#define MBEDTLS_SSL_RECORD_SIZE_LIMIT
/* One session holds an ephemeral key, the handshake and traffic secrets' keys, a hash or two: a few slots. */
#define MBEDTLS_PSA_KEY_SLOT_COUNT 8

/*
 * A45, A75 ipaRetrieveCoaps: DTLS 1.2 (RFC 6347) for ESipa over CoAP (SGP.32 v1.3 clause 3.1.2.2: "the DTLS
 * requirements defined in section 2.6.3.2 SHALL apply"), on the same TLS 1.2 client and suites. The pinned library
 * has no DTLS 1.3 (RFC 9147). The client answers a HelloVerifyRequest (RFC 6347 clause 4.2.1, "Clients MUST be
 * prepared to do a cookie exchange with every handshake"), keeps the replay window of clause 4.1.2.6, and offers the
 * Connection ID of RFC 9146 (clause 3.1.2.2: "IPA and eIM SHOULD use Connection ID"), its own of length 0: the IPAe
 * needs none from the eIM, and sends the eIM's, which keeps the association over a change of the device's address.
 */
#define MBEDTLS_SSL_PROTO_DTLS
#define MBEDTLS_SSL_DTLS_HELLO_VERIFY
#define MBEDTLS_SSL_DTLS_ANTI_REPLAY
#define MBEDTLS_SSL_DTLS_CONNECTION_ID
#define MBEDTLS_SSL_DTLS_CONNECTION_ID_COMPAT 0
#define MBEDTLS_SSL_CID_IN_LEN_MAX 8
#define MBEDTLS_SSL_CID_OUT_LEN_MAX 8
/*
 * Session resumption of DTLS 1.2 for ESipa over CoAP (SGP.32 v1.3 clause 3.1.2.2, page 50: "IPA SHOULD implement
 * both ... The Session Identifiers as defined in RFC 5246 [8], or The Session Tickets as defined in RFC 5077
 * [20]"). Session identifiers need no switch of the library (its client keeps them); the tickets are the
 * client's side of RFC 5077 alone (no MBEDTLS_SSL_TICKET_C: the card issues none). The library offers them on
 * every client it configures; core/src/tls_client.c turns them off on each session but the IPAe's DTLS session
 * to an eIM (urdos_tls_offer), so that no other ClientHello changes (HTTPS, the SM-DP+'s, SCP81, SCP82).
 */
#define MBEDTLS_SSL_SESSION_TICKETS

#endif
