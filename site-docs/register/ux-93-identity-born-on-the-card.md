---
title: "UX-93: The identity born on the card: a key pair made in personalisation and a certificate request"
state: built
rows: []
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

# UX-93: The identity born on the card: a key pair made in personalisation and a certificate request

**Kind**: extension. **Decision**: the command runs under the ECASD's EUM key set; no GSMA key in its tests. **Clauses**: SGP.22 v3.1 clauses 2.4.2 (page 32 and 33) and 4.5.2.1.0.2 (Table 11, page 238); SGP.32 v1.3 clause 2.4.2 (page 18); GPCS v2.4 clauses 5.3.2.2, 5.3.2.3 (page 59) and 11.11; RFC 2986 clauses 4.1 and 4.2; RFC 5480 clause 2.1.1; RFC 5639 clause 4.1; RFC 5758 clause 3.2. No standard defines the command, its DGI, the request as the card's answer or the state it is taken in.

## What it is

A card can be made without its eUICC key pairs. It makes each key pair itself, keeps the private key, and gives out
only a PKCS#10 certification request over the public key, signed with the new private key. The EUM certifies the
request's key and sends the certificate back. The card holds the certificate to the key it made and to its EID, and
from then on it is personalised: it makes no request again. The private key is never answered by any command.

The card has two states for this, the ECASD's life cycle states of GPCS v2.4 clause 5.3.2:

| State | When | What the ECASD takes |
| --- | --- | --- |
| SELECTABLE `07` (personalisation) | the card holds no SK.EUICC on either curve when its ECASD is made | REQUEST; the certificates of its keys; CI keys and EUM certificates beside them |
| PERSONALIZED `0F` (operational) | a card made with its keys, or from the sequence that certifies a key it made | the renewal; REQUEST is refused |

## Why

A private key made off the card exists, however briefly, outside it. Neither SGP.22 v3.1 nor SGP.32 v1.3 says where the
eUICC's key pair is made. SGP.22 v3.1 clause 2.4.2 has the ECASD "installed and personalized by the EUM (eUICC
Manufacturer) during the eUICC manufacturing", its personalisation "done in a certified 'GSMA SAS-UP environment'"
(page 33), and lists among the functions of the EUM's key set "Generate a new Public/Private Key pair to support a new
curve", leaving the means out of scope, provided it is "a GlobalPlatform [8] mechanism with a minimum security level
corresponding to the security level of the key/Certificate on which the operation is performed". The card's means is
STORE DATA in a session of the ECASD's EUM key set, at C-MAC at least and with keys of 16 octets at least, as for every
ECASD function the card has. SGP.32 v1.3 clause 2.4.2 takes the ECASD "as defined in SGP.22".

The state is the ECASD's own life cycle. SGP.22 v3.1 clause 2.4.2: "After eUICC manufacturing, the ECASD SHALL be in
life-cycle state PERSONALIZED". GPCS v2.4 clause 5.3.2.2 has a domain in SELECTABLE "able to receive commands
(specifically personalization commands)"; clause 5.3.2.3 leaves the condition for PERSONALIZED to the domain ("has all
the necessary personalization data and keys") and makes the transition, "initiated by the Security Domain itself",
irreversible. SELECTABLE is a state of manufacturing: REQUEST and the certificate's sequence are the EUM's
personalisation, run in its SAS-UP environment, and a card leaves manufacturing PERSONALIZED, as clause 2.4.2 asks. A
card made with `form = "card"` that left the EUM still SELECTABLE would depart from that clause; the card cannot tell, and
the EUM's process is what keeps it from happening.

## How it is built

Always built, in every port, in `core/src/ecasd.c` (`urdos/ecasd.h`). A card whose image gives the ECASD no EUM key set
has no ECASD session and so no request.

## How it is configured

urdos-build, `[identity]` with `form = "card"`: `number` (and `iin`) make the EID as for `form = "make"`; per curve
(`[identity.nist]`, `[identity.brp]`) only `eum_cert`; `ci` as for every form; `[identity.ecasd]` is required:
`key_version` (`30` to `3F`, default `30`) and `enc`, `mac`, `dek`, AES keys of 16, 24 or 32 octets, one length for the
three. The image then holds the EID, the EUM and CI certificates and the ECASD's key set, and neither eUICC key nor eUICC
certificate. `identity.ecasd` may be given with the other forms too; there it gives the ECASD its key set and the card
is made PERSONALIZED. By hand: `identity_pack.py`'s `ecasd_keys` file, and an identity folder without `sk_euicc_*` and
`cert_euicc_*`.

## How it is operated

In a session of the ECASD's EUM key set (SELECT of the ECASD, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE at C-MAC at
least), STORE DATA in the DGI format (P1 `08`, the last block `88`, or `89` for REQUEST) carries:

| DGI | Value | In SELECTABLE | In PERSONALIZED |
| --- | --- | --- | --- |
| `0F41` REQUEST | one octet: `01` NIST P-256, `02` brainpoolP256r1 | alone in its sequence, its block an ISO case 4 command (P1 `89`, b1 of GPCS v2.4 Table 11-89; with `88` it is refused `6A 86` and nothing is made, clause 11.11.3.1); the curve's key pair made when it has none pending, the request answered (Le `00`, `61 XX`) | `69 85` |
| `0F11`, `0F12` CERT.EUICC | the certificate in DER | its key has to be a pending key; the sequence makes the ECASD PERSONALIZED | the renewal |
| `0F40` KEY_GENERATE, `8F01`, `8F02` SK.EUICC | | `69 85` | the renewal |

The request (RFC 2986 clauses 4.1 and 4.2) is version 0; its subject is one RelativeDistinguishedName, the
serialNumber with the EID's 32 digits as a PrintableString (SGP.22 v3.1 Table 11 has the eUICC certificate's
serialNumber so); its subjectPKInfo is id-ecPublicKey with the curve's named OID and the uncompressed point (RFC 5480
clause 2.1.1, RFC 5639 clause 4.1); its attributes are empty; it is signed with the new key by ecdsa-with-SHA256, the
parameters absent (RFC 5758 clause 3.2). It is at most 235 octets and fits one response. The EUM sets the certificate's
other subject attributes: Table 11 asks for 'organization' beside 'serialNumber', with a value the EUM certificate's
nameConstraints allow.

A REQUEST asked again while the curve's key is pending answers a request over the same key: the pair is made once. Its
certificate comes back through the ECASD's usual sequence (DGIs `0F11`, `0F12`, and `0F21`, `0F22` with an EUM
certificate), held as every renewal is: signed by the curve's EUM certificate, whose authority key identifier it carries,
the EID of its subject the card's, its key a pending key's, the two certificates within their room. A sequence in
SELECTABLE that leaves no curve with its key and chain is refused `69 85`, a certificate of another key, EID or issuer
`6A 80`.

On the workstation:

    tools/urdos_build.py card-request <store.flash> --config <config.toml> --curve nist --out request-nist.der [--host build/host/urdos-host]
    tools/urdos_build.py card-install <store.flash> --config <config.toml> --cert euicc-nist.der [--cert euicc-brp.der] [--eum-cert <der>]

Both take the ECASD's key set from the configuration of the build, drive `urdos-host --flash <store.flash> --stdin` with
the host's side of SCP03 (`tools/urdos_build/card_identity.py`), and check the request with OpenSSL before they write
it. The library API has `card_request` and `card_install`.

## What it changes on the card, and what it never touches

REQUEST writes the curve's pending key, an object of the platform's file system no command reads, in the command's
transaction; the answer goes out after the transaction. The certificate's sequence writes CERT.EUICC, moves the pending
key to SK.EUICC, removes every pending key and writes the ECASD's life cycle state, all in its last block's one
transaction. A power cut before that commit leaves the card in personalisation with its pending key, so the same request
can be asked for again and the same certificate sent again. The EID, the EUM and CI certificates and the ECASD's key set
are not written. A factory reset (UX-07) keeps SK.EUICC and the certificates and not a pending key: a card reset in
personalisation makes a new pair at its next REQUEST, a personalised card stays PERSONALIZED.

## Limits

The card makes one key pair per curve in personalisation. A curve the certificate's sequence leaves without a
certificate has none afterwards; a key of it later is the renewal's (KEY_GENERATE and its certificate). The renewal
can still bring in a private key under the EUM key set, as SGP.22 v3.1 clause 2.4.2 lists. The request carries no
attributes and no proof beyond its own signature: the EUM knows the card by the session of its EUM key set.

## Tests

`tests/test_ecasd.c`: `test_ecasd_table` (the DGI `0F41` in the table transcribed twice); `test_ecasd_request_flow`
(the requests on both curves read member by member and verified, the pending key's point, the request asked again and
over a power cycle, the certificate taken, SK.EUICC the pending key, PERSONALIZED, no request after, the renewal after
it); `test_ecasd_request_refusals` (PERSONALIZED, a value of another length or curve, REQUEST beside another DGI,
KEY_GENERATE and an SK DGI in SELECTABLE, a certificate with no request, of another key, EID or issuer, a sequence that
certifies nothing, no session, no EID, an EID that is not digits; nothing changes); `test_ecasd_request_cuts` (a cut at
each flash operation of REQUEST and of the certificate's sequence, three ways, on the page and the sector store: the
card as before or as made, and on to the end). `tests/test_card_identity.py` (meson test `card identity`): a test PKI
made at each run, an image of `form = "card"` built by urdos-build, the requests through `card-request` verified by
OpenSSL, the certificates held to Table 11 by `tools/euicc_identity.py`, the refusals, `card-install`, GetCerts of
both chains, and the request refused after.
