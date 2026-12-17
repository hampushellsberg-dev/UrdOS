# Pinned sources of other projects

## Mbed TLS 3.6.8

- What: the crypto library of the plan ("one library").
- From: the release archive `mbedtls-3.6.8.tar.bz2`, SHA-256
  `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b`.
- Taken: `library/`, `include/`, `LICENSE`, `README.md`, unchanged. Nothing in these folders is
  edited here; a fix goes upstream and arrives with the next pinned release.
- Licence: Apache-2.0 or GPL-2.0-or-later, at the choice of the user of the library.
- Built: only what `core/crypto/urdos_mbedtls_config.h` switches on, from the files `meson.build`
  names. Today that is AES-128 encryption (`aes.c`), SHA-256, the message digest layer and
  HMAC_DRBG (`sha256.c`, `md.c`, `hmac_drbg.c`), the two curves of the concealed subscription
  identifier, Curve25519 and secp256r1, with Diffie-Hellman on them (`bignum.c`, `bignum_core.c`,
  `constant_time.c`, `ecp.c`, `ecp_curves.c`, `ecdh.c`), and the library's own allocator for a
  fixed buffer (`memory_buffer_alloc.c`, `platform.c`), with `platform_util.c`. The curves are
  configured for memory, not speed: a window of 2 for the point multiplication, no table for the
  base point, numbers of 48 bytes at the most.
- The card's code reaches the library in these files: `core/src/crypto_aes.c`,
  `core/src/crypto_hash.c` (SHA-256 and HMAC), `core/src/crypto_ecdh.c` (the two curves and the
  check of another's public key), `core/src/crypto_random.c`, which also holds the arena the
  library allocates in, `core/src/rsp_pki.c` (the certificates and signatures of RSP) and
  `core/src/tls_policy.c` (X.509, PK and ECP for the eIM's TLS certificates, G8.1),
  `core/src/tls_client.c` (the IPAe's TLS 1.2 client, G8.3: the SSL layer with the two
  ECDHE_ECDSA suites with AES-GCM, SHA-384 for the second suite's PRF, restartable curve work),
  and `core/src/crypto_same.c` (the library's constant-time comparison).
- Since G8.3 (merged 2026-11-28) `meson.build` also names `block_cipher.c`, `cipher.c`,
  `cipher_wrap.c`, `gcm.c`, `sha512.c`, `ssl_ciphersuites.c`, `ssl_client.c`, `ssl_msg.c`,
  `ssl_tls.c` and `ssl_tls12_client.c`; the switches and their reasons are in the config. An image
  that does not list the IPAe links none of the SSL layer (the linker leaves it out).
