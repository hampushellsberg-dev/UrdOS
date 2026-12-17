---
title: "Internals"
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

# Internals

What lies under the commands: how the card keeps its data on flash, what it keeps in RAM, how it draws random numbers,
and the switches that leave a subsystem out of a build.

## Persistence, layer by layer

```mermaid
flowchart TB
    CMD["a command's handler"]
    FSY["fs.c: a file system"]
    AREA["area.c: a Java Card area<br/>(package area, heap)"]
    PLAT["platform.c: the platform<br/>items, registry, profiles' tables"]
    SLICE["slice.c: a slice, a file system's units"]
    TX["tx.c: the storage's one transaction"]
    STORE["store.c: the store<br/>pages, journal, checksums, cipher"]
    FLASH[("NOR flash: the port's read,<br/>program and erase")]
    CMD --> FSY --> SLICE
    CMD --> AREA --> SLICE
    CMD --> PLAT --> SLICE
    SLICE --> TX --> STORE --> FLASH
```

The card writes the flash only through the store, and every command is one transaction: what the command wrote either
all exists after a power cut or none of it does. The platform owns the storage's one transaction. It keeps a slice for
its own file system (the platform items and the registry of profiles) and one slice per profile; a profile may also
have two areas, a package area for its load files and a heap for its applets' objects, and the ISD-A has the same two
outside every profile. An area is made when it is first needed.
<!-- core/include/urdos/store.h:20 power cut; core/include/urdos/platform.h:20 the owner of a storage; core/src/tx.c:94 urdos_tx_commit -->

## The store

The store gives the layers above it a plain range of octets with transactions, on NOR flash that programs a page at a
time and erases a larger unit. It never programs a page twice between erases: a changed logical page is written as a
new copy at the head of a ring, and the old copy is reclaimed when its erase unit comes round. Up to four pages of the
open transaction are held in RAM until the commit or until their place is needed, and at least eight pages are held
back for what power cuts cost.
<!-- core/include/urdos/store.h:20 the store; core/include/urdos/store.h:138 URDOS_STORE_CACHE_SLOTS; core/include/urdos/store.h:141 URDOS_STORE_SLACK_MIN; core/src/store.c:714 urdos_store_commit -->

### The page and the format versions

A page is a header and its content. The header is the page's kind (1 octet), the store's identity (1), the logical
page (2), the transaction (4) and the running number (4). On a store whose cipher has a tag, the tag follows (8 octets).
Then comes the checksum over everything before it and the content.

| Version | Tag | Checksum | Header | Content of a 256-octet page |
|---|---|---|---|---|
| 1 | no | CRC-32, 4 octets | 16 | 240 |
| 2 | yes | CRC-32, 4 octets | 24 | 232 |
| 3 | no | CRC-64, 8 octets | 20 | 236 |
| 3 | yes | CRC-64, 8 octets | 28 | 228 |
<!-- core/include/urdos/store.h:126 URDOS_STORE_HEADER; core/include/urdos/store.h:128 URDOS_STORE_SUM; core/include/urdos/store.h:130 URDOS_STORE_HEADER_V3_TAGGED; core/src/store.c:221 urdos_crc64; core/src/store.c:69 urdos_crc32 -->

A store is made in version 3. Its CRC-64 is CRC-64/XZ, whose check value `995DC9BBDF1939FA` the tests hold. A page
that a power cut stopped in its program holds its checksum by chance once in 2^64 such cuts, not once in 2^32. On a
tagged store such a page would count as a forgery, so the wider checksum keeps a power cut from counting toward the
card's termination ([UX-15](../register/ux-15-store-format-3.md)).
<!-- tests/test_store.c:603 urdos_crc64; core/src/store.c:1173 urdos_store_format -->

A flash that holds no page of version 3 is mounted in the version before it (1 in clear, 2 tagged) and stays in it
until it is formatted again; nothing is migrated in place, because a version 3 page has four octets less content and
every slice would move. A firmware from before version 3 that meets a version 3 store answers a format error, and the
Pico 2 then runs a card without files and erases nothing.
<!-- core/include/urdos/store.h:119 version 3; core/src/store.c:1178 urdos_store_format_version -->

### Format 3 across firmware updates

Version 3 is the store's first public format, and it is kept across firmware updates: a firmware update that retains
the profiles (UX-07) finds on the flash what an earlier firmware wrote, and every later build mounts it, reads it and
writes on in it. The promise is held by byte images. `tests/data/store-v3` keeps a card's whole flash in format 3, once
on each geometry of the power-cut suite (pages of 32 octets erased one at a time, pages of 32 octets in erase units of
256, pages of 256 octets in sectors of 4,096), ciphered and tagged as the workstation keeps its store, and once more on
the Pico 2's geometry in clear, as the board keeps its store until it is sealed. Each card holds a profile in the shape of
a TS.48 test profile with test identities only (an MF with its EFs, DF.TELECOM with a link, a USIM with a cyclic counter
file and a BER-TLV EF, an ISIM), PINs with tries used, Milenage's sequence numbers and the limit on AUTHENTICATE, a
security domain with SCP80 and SCP03 key sets and its replay counter, the ISD-R's key set and the eUICC's identity; the
ring went round twice before the image was taken, so it holds pages that cleaning moved and garbage between them. The
images are made by the core's own creation functions from the script `tests/data/store-v3/card.prov`, never by hand, and
their SHA-256 sums are kept beside them.
<!-- core/include/urdos/store.h:265 URDOS_STORE_VERSION; tests/test_store_v3.c:100 IMAGES -->

With every build `tests/test_store_v3.c` checks each image's sum, mounts it without a write in version 3, reads every
item back (against the image's listing, and the identity, the profile's record, its files, PINs, counters and key sets
again by value), then runs card transactions on it with the power cut at each flash operation they make, in the flash
model's three styles and with a second cut while the card writes on: the store holds the state before or after the cut
transaction and nothing else, and the card reads as it was. The Pico 2 counts its store's logical pages from the flash at
every start, and that count enters every page's identity octet, so the test holds it too: 3039 logical pages on the 383
sectors of the board's store. A build whose store makes another version than 3
(`URDOS_STORE_VERSION` in `core/include/urdos/store.h`) does not pass that test unless it declares its migration from
version 3 (`URDOS_STORE_MIGRATES_FROM_3`); the images stay. `tools/store_v3_images.py` remakes the images and compares
them with the kept ones; it refuses when format 3's layout has changed in the source (the page header's defines, the
CRC-64, the identity byte, the cipher's counter block, the tag's input and the derivation of the keys).
<!-- tests/test_store_v3.c:1085 test; tests/test_store_v3.c:893 test_cuts; tools/store_v3_images.py -->

### Cipher and tag

A port can give the store a cipher. Its `apply` ciphers a page's content in place with AES in CTR mode, the counter
block made from the format value, the running number and the physical and logical page; its `tag` proves the page with
an AES-CMAC truncated to 64 bits over the format value, the physical page, the header and the ciphered content. The two
keys come from the one key the chip would hold, by the KDF in counter mode of NIST SP 800-108r1 with CMAC.
<!-- core/src/store_cipher.c:71 urdos_store_aes_ctr; core/src/store_cipher.c:96 urdos_store_aes_cmac; core/src/store_cipher.c:42 urdos_store_key -->

With a tag, a page whose checksum holds and whose tag does not is a page the store did not write. It is never read as
data, and the store counts it (`urdos_store_alarm`) toward the card's fault count and termination
([UX-05](../register/ux-05-fault-count-and-termination.md)). The workstation's flash files are ciphered and tagged
under a test key; the Pico 2's store is in clear until the board is sealed
([UX-02](../register/ux-02-store-cipher-and-sealing.md)).
<!-- core/src/store.c:919 urdos_store_alarm; ports/pico2/main.c:269 No cipher -->

### Power-cut safety and how it is tested

The store is changed only with its power-cut suite green on all three geometries of `tests/test_store.c`: pages of 32
octets erased one at a time (48 units), pages of 32 octets in erase units of 256 (12 units), and pages of 256 octets in
sectors of 4,096 (6 units, the Pico 2's flash). On each the suite cuts the power at every flash operation, cuts it a
second time during the recovery, and writes on; it runs once in clear and once ciphered and tagged, and again on stores
of versions 1 and 2. The flash model (`tests/flash_model.c`) is hostile on purpose: an operation the power cuts has
left nothing, all of it, or any part of it, and the model is not relaxed to make a test pass.
<!-- tests/flash_model.h:52 cut_style; tests/test_store.c:1692 test_power_cuts; tests/test_store.c:1693 test_power_cuts; tests/test_store.c:1694 test_power_cuts; tests/test_store.c:1714 test_power_cuts_on -->

The board's own store, 383 sectors of 4,096 octets, has its suite in `tests/test_store_board.c`: the flash is first
taken round without cuts until it is full of live pages, and then a window of transactions that runs past the flash's
end into the next lap is cut at every one of its operations, in the three styles, with a second cut during recovery.
A power cut empties the RAM, so a change to what the store keeps in RAM is also run on a flash that refuses while the
card stays powered (`tests/test_card_store.c`). Above the store, `tools/check.sh` replays the recorded bring-up on flash
files of three geometries, the last the Pico 2's whole store (`256:4096:383`). How the suite fits the other tests is on
[Testing](testing.md#the-power-cut-suite).
<!-- tools/check.sh:436 geometry -->

## The platform items

The platform keeps what belongs to the eUICC and to no profile as items: files of the platform's file system, each with
a file identifier in the range `70xx` and a most length. They are one X-macro, `URDOS_PLATFORM_ITEMS` in
`core/include/urdos/platform.h`.
<!-- core/include/urdos/platform.h:229 URDOS_PLATFORM_ITEMS -->

| Group | Items |
|---|---|
| The eUICC's identity | EID `7001`; CERT.EUICC and CERT.EUM for NIST P-256 and brainpoolP256r1 `7002` to `7005`; the CI keys `7006` and what the card keeps of each CI `7018`; the ECASD's EUM key set `7060` and a renewal's stage `7061` |
| RSP | the default SM-DP+ address `7007` and its initial value `7009`; the Root SM-DS address `700A`; the RAT `700B`; a memory reset begun `7008`; the SAS number `700F`; a kept one-time key `7016`; the lower time reference `7017`; the CRL state `7040` |
| SGP.32 | the eIM configuration `700C`; the association token counter `700D`; the PSMO state `700E`; the IPAe's state `7014`; the eIM's TLS CRLs `7015`; the injection port `7019` |
| The card's fault count | the faults a countermeasure detected `7010` and the count at which the card terminates `7011` ([UX-05](../register/ux-05-fault-count-and-termination.md)) |
| Java Card | `uicc.access`'s FileView objects `7012` |
| GlobalPlatform and OS life | the Key-DEK policy `7050`; the ISD-A and the ISD-R key sets as the factory made them `7054`, `7055`; an ELF Upgrade session `705C` |
| Others | the stored SUSPEND UICC status `7020`; the USAT Interpreter's store `7034` to `7037`; the HPSIM's poll interval `706C` |
<!-- core/include/urdos/platform.h:230 X(EID; core/include/urdos/platform.h:249 X(EIM_CONFIG; core/include/urdos/platform.h:322 X(ELF_UPGRADE; core/include/urdos/platform.h:332 X(CI_INFO; core/include/urdos/platform.h:333 X(ECASD_KEYS -->

Each item is changed in the command's transaction, so it follows the store's power-cut rules. A factory reset after an
OS update without RETAIN makes the store again from nothing, keeping only what the factory made
([UX-07](../register/ux-07-os-orders-and-factory-reset.md)). The IPAe's settings and the last mobile country code it saw
are kept on the platform too. Every item with its length and its meaning is on the generated page [Platform
items](../reference/platform-items.md).

## The RAM model

### A card session

A card session runs from a power-on or a reset to the next. Power-on and a warm reset run the same sequence: the start
on the platform (a profile whose installation did not end is dropped, a memory reset begun is carried on, a marked
profile change is made, the current profile is mounted), the store's alarm looked at, the session's state cleared, and
the random source's start-up tests. Power-off only clears the session's state.
<!-- core/src/card.c:704 urdos_card_power_on; core/src/card.c:743 urdos_card_reset; core/src/card.c:727 urdos_card_power_off; core/src/card.c:630 start_platform -->

What every new session starts without (`clear_volatile`): the current files and applications of every channel, the
channels themselves, every secure channel session and the domains' listings, the PINs verified, what the terminal
declared, the proactive session, the toolkit's and BIP's state, the OTA state and a pending answer, an RSP session, a
half-sent ES10 request, a LOAD or STORE DATA sequence, the random generator, the TS 102 484 associations and the
encapsulated sessions. A card reset also clears the Java Card transient arrays and deselects every applet.
<!-- core/src/card.c:245 clear_volatile; core/src/card.c:289 urdos_random_clear -->

What the card keeps across a warm reset is what lies outside that list: the mounted store and platform (the current profile is closed and mounted again
by the start), the crypto arena (empty between commands but for the generator, which is cleared), and the Java Card runtime's persistent state, which
is on flash anyway. A power cycle of the board loses all RAM; the workstation process keeps its RAM across the virtual reader's power events. One value
is kept in RAM only and survives a warm reset but not a power cycle: the IPAe's count of failed attempts to reach the eIM
([UX-21](../register/ux-21-network-loss-trigger.md)).

### The board's RAM

The Pico 2's firmware has no heap. Its buffers are static: the store's map of two entries per logical page for up to
6,144 logical pages, the platform's table of up to 2,048 units, the tables and file systems of the enabled profile and
of a profile being installed, the USB link's frame buffer of an extended APDU, the display's text. The firmware's RAM
figures are on [Hardware](hardware.md#ram-stack-and-the-boards-limits).
<!-- ports/pico2/main.c:141 LOGICAL_MAX; ports/pico2/main.c:157 g_map; ports/pico2/main.c:159 PLATFORM_ROOM_MAX -->

### The crypto arena

The crypto library (the vendored Mbed TLS 3.6.8) allocates only in a fixed arena of 24,576 octets in
`core/src/crypto_random.c`, counted with the card's RAM; the card has no other heap. One generator is alive at a time
and holds 232 bytes; nothing else stays in the arena between commands, except the IPAe's TLS session from its begin to
its end. The largest user is that TLS client, and the arena is sized for it. A build for the sanitizers lets the library allocate from the C library instead, so that they can see an overrun. A
card that terminates overwrites the arena whole.
<!-- core/include/urdos/random.h:43 URDOS_CRYPTO_ARENA_BYTES; core/src/crypto_random.c:32 fixed arena; core/src/crypto_random.c:51 arena; core/src/crypto_random.c:63 sanitizers; core/src/card.c:128 urdos_crypto_arena_wipe -->

## Random numbers

A random number is drawn only through `urdos_card_random`, inside a command. The generator is the HMAC_DRBG of NIST
SP 800-90A r1 clause 10.1.2 with SHA-256. At the first draw of a card session it is instantiated from the 32-octet seed
kept on the storage (on the platform, whichever profile is enabled) followed by up to 32 octets of the port's noise.
Its first output is the next session's seed and goes to the storage in the same command's transaction, so it is there
before the command's answer. The generator is never reseeded within a session and is cleared at its end. Tests run
without noise and with the seed of `tests/support.h`.
<!-- core/src/card.c:555 urdos_card_random; core/include/urdos/random.h:37 URDOS_RANDOM_SEED_LEN; core/include/urdos/random.h:38 URDOS_RANDOM_NOISE_MAX; core/src/crypto_random.c:187 urdos_random_seed -->

The noise comes from the card's entropy source (`core/src/entropy.c`, NIST SP 800-90B). The port hands raw samples; they pass the health tests of clause 4 before any conditioning: the
Repetition Count Test, the Adaptive Proportion Test, the project's own repetition test at the lags 2 to 8, and, where a sample has more than one bit, a proportion test on each bit. A
start-up test over 1,024 samples, and the conditioner's known answer, run at every power-on and reset. Then SHA-256 conditions a fixed number of samples into the 32 octets of noise. A
failed test is persistent: the source gives nothing until a later start-up test passes, the card answers `6F00` to whatever needs a random number, and the failure is not counted toward
the card's termination ([UX-16](../register/ux-16-entropy-6f00.md)).
<!-- core/include/urdos/entropy.h:20 NIST SP 800-90B; core/include/urdos/entropy.h:45 URDOS_ENTROPY_STARTUP_SAMPLES; core/include/urdos/entropy.h:50 URDOS_ENTROPY_LAGS; core/src/entropy.c:153 urdos_entropy_init; core/src/entropy.c:355 urdos_entropy_start; core/src/card.c:547 start_random -->

On the Pico 2 the samples are the RP2350's TRNG read raw, one bit a sample. The claim is 0.1 bit of min-entropy a
sample, with a false positive rate of 2^-40, chosen below what such a source is expected to give; the assessment of the
board's raw data is part of the attended sessions on the board ([Testing](testing.md#attended-sessions-on-the-board)). On the workstation the samples come from the
operating system's random source; `--noise <file>` puts that file's 32 octets in the place of the source's output, for
a run that has to be repeatable. The requirements of SP 800-90B are answered one by one in the repository file
`docs/entropy-source.md`.
<!-- ports/pico2/main.c:369 g_entropy_claim; ports/host/main.c:586 os_noise -->

## Java Card memory

The Java Card runtime needs a place: the runtime's state, and for each owner (the ISD-A and the enabled profile) a
package area and a heap, each a slice of the platform with its table in RAM. The port gives the place with
`urdos_card_set_jc`. The workstation card does so on a flash file, with tables of 256 units per area; on an image it
gives none. The Pico 2 firmware gives the place as well, so that applets run on the board, among them the profile's
SCP81 polling applet. The RAM it takes is inside the spare that `budget.json` holds the board to
([Hardware](hardware.md#ram-stack-and-the-boards-limits)).
<!-- ports/host/main.c:142 applet_rt_give; core/include/urdos/platform.h:37 package area -->

A profile that is being downloaded may carry an applet while another profile is enabled. Its instance is made inside its
ISD-P during the download, in the download's transaction, in a short-lived third Java Card space that holds the installing
profile's heap and code beside the enabled profile's. The instance's registrations (the Toolkit Registry, its menu
entries, events and timers, its selectability) take effect only while its profile is enabled. The third space has its own
part of the transient arena, placed after the ISD-A's and given only when all three fit, and its own AID objects; on the
M33 it adds 1076 octets to the place the port gives.

## Limits

A store of version 1 or 2 keeps its CRC-32 until it is formatted. Nothing detects a store rolled back by writing an old
copy of the flash: the monotonic counter in the RP2350's OTP against that is written at sealing. The board's store is
in clear before sealing. The limits per area are in the Limitations section.

## Build switches

A subsystem left out of a build costs no flash and no RAM there. The switches are in three places. The board's CMake
options are on [The Pico 2](../getting-started/pico2.md); every switch with its default is in the Configuration
section.

| Where | Switches |
|---|---|
| The feature table, `core/include/urdos/features.h` | `URDOS_HAS_*`, one per function: on are SMS-PP download, BER-TLV files, the GBA, LKE and MBMS contexts, eAKA, the NAI identities, SUCI for 5G NSWO and the network identifier; off are USAT pairing, the VGCS and HTTP Digest contexts, BCAST and ProSe. A function that is off has its services cleared in EF.UST and EF.IST when a profile is installed. |
| meson options, `meson_options.txt` | `ipae` (on), `bip_echo` (the workstation's test application), `elf_upgrade` (off; with it off a cross build carries none of its code), `euiccinfo2_uicc_capability_bits`, `euiccinfo2_more_claims`, `scws_tls_legacy`, `suci_hybrid` (auto: on for the workstation, off for cross builds), `masking` (on), `cattp_retries` (3) |
| The board's CMake options, `ports/pico2/CMakeLists.txt` | `URDOS_IPAE` (on), `URDOS_MASKING` (on), `URDOS_OS_UPDATE`, `URDOS_OSBOOT_HYBRID`, `URDOS_EVERY_OPTION` (off) |
<!-- core/include/urdos/features.h:59 URDOS_HAS_TOOLKIT; core/include/urdos/features.h:60 URDOS_HAS_SMS_PP_DOWNLOAD; meson_options.txt:27 elf_upgrade; meson_options.txt:35 suci_hybrid; meson_options.txt:37 masking; meson_options.txt:41 cattp_retries; ports/pico2/CMakeLists.txt:41 URDOS_MASKING; meson.build:44 URDOS_HAS_ELF_UPGRADE; meson.build:54 URDOS_HAS_SUCI_HYBRID; core/src/services.c:238 urdos_services_settle; ports/pico2/CMakeLists.txt:141 URDOS_EVERY_OPTION -->

The toolkit service flag `URDOS_HAS_TOOLKIT` is split by function, so that a service of a profile's service tables is
kept where the card does what it names: among them EF.UST service 29, SMS-CB download, whose ENVELOPE is handled, and
service 80, the connectivity parameters that the card's own BIP channels use. A service of a function the build does not
have is cleared when a profile is installed.
