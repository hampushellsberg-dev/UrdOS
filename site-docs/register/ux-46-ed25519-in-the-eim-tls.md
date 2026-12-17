---
title: "UX-46: Ed25519 in the eIM's TLS: the card reads it, the handshake refuses it"
state: in part
rows: [A498]
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# UX-46: Ed25519 in the eIM's TLS: the card reads it, the handshake refuses it

**Kind**: extension. **Decision**: no signing. **Clauses**: SGP.32 v1.3 clause 2.6.3.2 (page 21);
RFC 8410 clauses 3 to 6; RFC 8032 clauses 5.1.3, 5.1.7; RFC 8446 clauses 4.2.3, 4.4.2.2, 4.4.3.

## What it is

SGP.32 v1.3 clause 2.6.3.2 lists "Ed25519 as defined in RFC 8410 [18], and x25519" among the curves the eIM's TLS MAY
support. The card verifies Ed25519 signatures and reads RFC 8410's certificates with its own code (RFC 8032 clause
5.1.7, cofactored; RFC 8410 clauses 3 to 6). Its TLS client takes no Ed25519 in a handshake: a server whose chain holds
an Ed25519 key or signature, or whose CertificateVerify is under ed25519 (0x0807), is refused, and an eIM entry whose
pinned key, pinned certificate or CA certificate is Ed25519 can never accept a server, so it is "no trust" before any
connection is made.
<!-- core/src/tls_policy.c:502 entry_usable --> <!-- core/src/tls_policy.c:296 unread --> <!-- core/src/crypto_ed25519.c:580 urdos_ed25519_certificate_read -->

## Why

The handshake is the crypto library's (Mbed TLS 3.6.8, vendored and not edited), and the library has the names of
Ed25519 and none of its code: the public-key reader has no id-Ed25519, so a certificate with such a key ends the
handshake with bad_certificate; the certificate reader stops at an Ed25519 signature algorithm, and its TLS 1.3 reader
then leaves that certificate out of the chain it hands on, so the policy never sees it; CertificateVerify has no case for
0x0807, and the writer of signature_algorithms leaves out what the library cannot verify. A policy that accepted an
Ed25519 chain would never be reached by a handshake, and offering 0x0807 would let a server pick what the library then
refuses. The clause makes the curve a MAY; P-256, which it makes a SHALL, is what the card offers.

## How it is built

Nothing to configure. The TLS client offers ecdsa_secp256r1_sha256 alone (core/src/tls_client.c, signature_algorithms).
The policy judges an entry before a connection (urdos_tls_policy_check, urdos_tls_policy_certificate_trust) with the
library's readers, which refuse Ed25519 material, and maps "a kind of key or signature algorithm the build does not have"
to unsupported_certificate for a certificate of the server's chain.

## How it is configured

It is not. An eIM configured with an Ed25519 trust entry is stored as given and gives no trust.

## How it is operated

An eIM that presents Ed25519 to the card is not reached: the IPAe's connection to it fails, as for any server the card
cannot authenticate.

## What it changes on the card, and what it never touches

Nothing is signed with Ed25519 and no Ed25519 key is held. The card's own Ed25519 verification is not on the
handshake's path.

## Limits

A library release with EdDSA in its public-key and TLS 1.3 code, or a patch decided under the vendor rule, is what the
handshake needs; the card's reader and verifier are then the policy's for the chain, and 0x0807 joins the offer with the
verifier wired in.

## Tests

`tests/test_tls_ed25519.c`, through the policy: RFC 8410 clause 10.2's certificate and five certificates of an Ed25519
CA, each as the server's leaf under an entry that can accept (a pinned P-256 key), unsupported_certificate with alert 43;
an Ed25519 CA, pinned key and pinned certificate each "no trust", and no kind
of trust read from an Ed25519 certificate; the same CA and leaf read by the card's own reader and the leaf verified under
the CA. `tests/test_tls_policy.c`: an Ed25519 leaf under a P-256 CA, unsupported_certificate.
