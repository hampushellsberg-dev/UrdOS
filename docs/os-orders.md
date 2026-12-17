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

# OS images and orders: the format the boot code takes

This page is for urdos-build. The code is the reference: `core/include/urdos/osupdate.h` (the header, the record, the
table `URDOS_OSU_ORDER_ROWS`), `core/src/osupdate*.c` (the checks), `tools/os_image.py` (a second implementation, held
to the first by `tests/test_os_image.py`) and `tools/urdos_build/orders.py` (the builder's orders). This page says
what they agree on.

## One encoding

An image and an order are the same file: a header of 128 octets, then a payload. An image's payload is firmware; an
order's payload is a fixed record, its kind named by one flag. The header is big-endian and its first 64 octets are
signed with ECDSA, SHA-256, on NIST P-256 (R and S, 32 octets each, at 64).

| Octet | Length | Field |
|---|---|---|
| 0 | 8 | magic `URDOS-OS` |
| 8 | 1 | format, 1 |
| 9 | 1 | target: 1 the workstation, 2 the Pico 2 |
| 10 | 1 | the index of the key that signs it: 0 to 3 a key of the boot code, 4 the operational key a rotation brought |
| 11 | 1 | flags, below |
| 12 | 1 | impact on the services: 0 none, 1 temporary, 2 permanent (orders: 2) |
| 13 | 1 | reboots needed (orders: 1) |
| 14 | 3 | SGP.22 version after the update |
| 17 | 3 | OS version (orders: 0.0.0) |
| 20 | 4 | IIN of the EUM, the EID's first 8 digits in BCD |
| 24 | 4 | rollback version (an order: at least the card's floor) |
| 28 | 4 | payload length |
| 32 | 32 | SHA-256 of the payload |
| 64 | 64 | signature over octets 0 to 63 |

The identity of an image or order is SHA-256 of its 64 signed octets. The card's status (GET DATA 'FF70', tag '87')
and `urdos_build.py inspect` both show it.

## Flags

The flags octet holds 0 (an image whose installation resets the card), `02` RETAIN (an image that keeps the
profiles), or exactly one order flag. Any other value is refused with FLAGS: RETAIN with an order, two orders at
once, the cipher flag `01`, any undefined bit.

| Flag | Order | Payload | Signed by | Taken |
|---|---|---|---|---|
| `04` | delete | 52 | the operational key | armed; the next start wipes everything, no OS after |
| `08` | terminate | 52 | the operational key | armed; the next start makes the card TERMINATED for good |
| `10` | rotate | 121 | the root key | at once, by the loader: no start, no reset |

An order is never firmware: it never starts, and it is no first install. Its payload is exactly its length, or LENGTH.

## Payloads

Delete and terminate, 52 octets:

| Octet | Length | Field |
|---|---|---|
| 0 | 16 | the card's EID (the ISD-R's, GET EUICC DATA tag '5A'; the status 'FF70' does not hold it) |
| 16 | 32 | the identity of the image the card runs (status tag '87') |
| 48 | 4 | the installation's number (status tag '8D'): an order for one installation is not taken by a later one |

Rotate, 121 octets: the 52 above, then

| Octet | Length | Field |
|---|---|---|
| 52 | 4 | the rotation's number: above every rotation the card took (status tag '8F') |
| 56 | 65 | the new operational key: its public point, `04` X Y, on NIST P-256 |

## Format 2: ECDSA and ML-DSA

A boot code built with ML-DSA keys beside its P-256 keys (`ports/pico2/osboot_keys_pq.h`, the CMake option
`URDOS_OSBOOT_HYBRID`) takes images and orders of format 2 alone; one without takes format 1 alone (FORMAT). Format 2
has the same 128-octet header with octet 8 set to 2, and after the payload a trailer:

| Octet after the payload | Length | Field |
|---|---|---|
| 0 | 1 | the ML-DSA parameter set: 1 ML-DSA-44, 2 ML-DSA-65, 3 ML-DSA-87 (`urdos/pq.h`); the boot code's key fixes it |
| 1 | 1312, 1952 or 2592 | the signer's ML-DSA public key; its SHA-256 is what the boot code holds |
| then | 2420, 3309 or 4627 | ML-DSA signature (FIPS 204, pure, deterministic) over the same 64 signed octets, context `URDOS-OS` |

Both signatures have to verify: the ECDSA one first (SIGNATURE), then the trailer (PQ). The payload's room in a slot
shrinks by the trailer. A key's fingerprint, which the record binds, is SHA-256 of its point, its ML-DSA set and the
SHA-256 of its ML-DSA public key. A rotation of format 2 is 154 octets: the 121 above, then the new key's ML-DSA set
(octet 121) and the SHA-256 of its ML-DSA public key (octets 122 to 153). `os_image.py` makes format 2 with `--ml-key`
(and `--new-ml-key` for a rotation), test keys from `os_image.py ml-keygen --test`.

## The two tiers

The boot code is built with up to four public keys (`ports/pico2/osboot_keys.h`, written by `urdos_build.py
boot-keys`). `OSBOOT_ROOT_KEYS` marks at most one of them as the root key (bit i for index i); a boot code without one
has one tier and takes no rotation.

- The first install binds two keys in the boot record: the root key of the boot code and the operational key that
  signed the first image. The root key cannot sign an image or a delete or terminate (ROOT, already at the header), and
  no other key signs a rotation (ROOT).
- Updates, reflashes, deletes and terminates are checked against the operational key alone (BOUND otherwise).
- A rotation replaces the operational key in the boot record. The card takes it when its root is the bound root, it
  names the card, the running image and the installation, its number is above the card's last rotation, and its new key
  is not the root key. Otherwise the verdict is ROOT or REPLAY. After it, images and orders under the new key name key
  index 4. The image that runs goes on running; the rotation names it, and the boot code holds it to that identity.
- The rotation is kept whole beside the record, and the boot code checks it again at every start. A record that names
  index 4 without a rotation that holds names no key, and nothing runs.
- A delete drops the root binding and the operational key. The first install after it binds both again. The number of
  rotations and of installations never falls, so a rotation made for an earlier installation is REPLAY.

## What the card answers

The loader (STORE DATA) refuses with '6A80' and gives the reason in the status, tag '88' (the verdict's number in
`URDOS_OSU_VERDICT_ROWS`). The verdicts orders meet are:

| Verdict | Why |
|---|---|
| ROOT | the wrong tier signed it, the card has no root bound, or the rotation makes the root the operational key |
| BOUND | signed by another key than the bound operational key |
| REPLAY | another card, image or installation; a rotation number not above the card's |
| UNCONFIRMED | an update is on trial; confirm it first |
| LIFECYCLE | a terminate on a board without a life-cycle unit |
| FLAGS, LENGTH | not an order this format defines |

After a terminate the board starts no OS. On the workstation, `urdos-host` prints that the card is TERMINATED and stops.
On the board, the life-cycle unit and the boot record read from the flash are the only inspection left.

The status (GET DATA 'FF70', '81' length form) gives what an order needs:

| Tag | Length | Value |
|---|---|---|
| '87' | 32 | the running image's identity |
| '8D' | 4 | installs |
| '8F' | 4 | rotations: the last rotation taken |
| '90' | 32 | the bound root key, SHA-256 of its point (0 for none) |
| '91' | 1 | the operational key's index, 4 after a rotation |
| '92' | 4 | the reset floor: an update without RETAIN at or below it is REPLAY |

## urdos-build

    urdos_build.py order terminate --key op.pem --running running.urdos --rollback N --eid <EID> --installs N --out end.order
    urdos_build.py order rotate --key root.pem --key-index 1 --running running.urdos --rollback N --eid <EID> \
        --installs N --rotation N --new-key new-op.pem --out rotate.order
    urdos_build.py inspect rotate.order

The signatures are deterministic (RFC 6979), so the same key and inputs give the same octets. `--new-key` takes the new
operational key's PEM file; only its public point goes into the order. After a rotation, sign with the new key and
`--key-index 4`.
