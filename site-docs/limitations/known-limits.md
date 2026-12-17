---
title: "Known limits"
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

# Known limits

This page lists the limits of the card that are not rows of the coverage sheet. Each was set or accepted by a project
decision. The rows of the sheet that a decision excludes or defers are on the [pages by area](index.md).

## The board

**Power from USB.** In a reader the Pico 2 is powered from USB, and the cable stays in. Started cold on the reader's supply
contact C1 alone, the board draws more than a reader may allow while its capacitors charge, and its ATR comes too late or
not at all ([UD-32](../register/ud-32-board-supply-current.md)).

**Contact classes and clock stop.** The Pico 2's firmware describes the front end it runs on: I/O on GP4, CLK on GP1 and RST on GP2 through 1 kOhm,
class B alone, clock stop not supported and TA1 `11` with T=0 alone (`95` with T=1 behind the build switch `PICO2_T1_OFFER`). The pins GP18 to GP21
and the supply sense on GP26 are written for a later front end with level translators and are not used. The departure from TS 102 221 clause 6.6 is
deviation [UD-01](../register/ud-01-board-electrical.md), and the speed [UD-02](../register/ud-02-transmission-factor.md).

**A profile package with an applet.** A build without the Java Card runtime refuses a package that has an application element,
with runtime-not-supported. A package without one installs, also when its header asks for javacard
([UX-97](../register/ux-97-packages-of-the-field.md)).

**The Java Card runtime's memory.** The runtime's RAM on the Pico 2 counts against the RAM that `budget.json` keeps spare
for buffers. An applet of the profile, the SCP81 polling applet among them, runs only where the board gives the runtime
that memory ([UX-23](../register/ux-23-scp81-agent-applet.md)).

**The flash and the profile room.** The 4 MB flash holds a 64 KB boot area, two OS slots of `0x138000` and a store of 1,568,768
octets (`budget.json`). A firmware build fits one slot's payload of 1,273,856 octets, the boot code its 49,152 octets, the stack
measured from the call graph is at most two thirds of what the firmware sets, and static RAM, stack and the fixed arenas leave at
least 65,536 of the 532,480 octets of RAM free. The platform keeps a quarter of the store's pages and there are 16 profile slots
by default; the store takes the TS.48 test profile at least eight times over. The room the card reports is on [the board in
figures](../reference/board-figures.md). A profile larger than the test profile takes proportionally more.

**Sealing.** Until the owner seals the board, its flash can be read over the debug port and BOOTSEL, the store is in clear on
the board, the boot code trusts test keys, and the rollback floor and the counter against a store rollback are not in the
chip's OTP. Sealing is irreversible and is the owner's step.

**Putting firmware on the board.** The firmware reaches the Pico 2 only as the owner's step: hold BOOTSEL and copy the board
file to the drive.

## Counting faults and attempts

**The fault count and the self-destruct.** Every detected fault of a countermeasure is counted in the store before the card
answers, and at the limit the card terminates itself. The default limit is 10 and is set per image; 65535 means never.
Termination is irreversible, a terminated card answers the ATR and an error to every command on the workstation, and on the Pico
2 it starts no OS and gives no ATR at all ([UX-05](../register/ux-05-fault-count-and-termination.md)). The count never resets. A
failing entropy health test is not counted ([UX-16](../register/ux-16-entropy-6f00.md)).

**The IPAe's attempt counts.** The count of failed attempts while the network is lost (`lossAttempts`) and the count of
attempts in a row that did not reach the eIM while a granted rollback waits (`rollbackAfter`) each default to 5 and are set
per image. Both are kept in RAM only and never written to the store, so that a modem that resets the card in a loop cannot
wear the flash. The loss count is kept over a warm reset and lost at a power cycle. A modem that power-cycles the card while
there is no service starts the count again each time, so the Profile Rollback or the Fallback Mechanism may not be reached in
that loop ([UX-21](../register/ux-21-network-loss-trigger.md)). Only "poll now" is taken unsigned from the terminal
([UX-19](../register/ux-19-poll-now.md)); every other command is taken only when signed by an eIM of the card's configuration.

**The seals of the runtime.** The Java Card runtime's method seals are an unkeyed CRC-32 checked on every frame; a keyed MAC
is the option not taken. A NULL seal or guard pointer means no check, which the tests' doubles need.

## The store

**Format 3 and the older firmware.** A firmware without store format 3 that meets a store formatted in version 3, after a
factory reset or a new image, answers a format error; the Pico 2 then starts a card without files and erases nothing.
Flashing a firmware with version 3 mounts the store again. A store of version 1 or 2 is read by both
([UX-15](../register/ux-15-store-format-3.md), [UX-06](../register/ux-06-os-update.md)).

**Rollback of the whole store.** A store can be rolled back by writing an old copy of the flash. The counter in the chip's OTP
that meets it is written at sealing ([UX-02](../register/ux-02-store-cipher-and-sealing.md)).

**Free memory after a deletion.** The free non-volatile memory the card declares (EUICCInfo2 extCardResource '82', GET
DATA 'FF21') is what it can promise now. The card answers EUICCInfo2 as SGP.32 v1.3 clause 5.9.2 and SGP.22 v2.7 clause
5.7.8 give it, and TS 102 226 clause 8.2.1.7.2 asks only that this memory be "at least available". The room a deleted or
shrunk file leaves inside a profile's file system, or inside the platform's own, is counted when that file system is next
compacted: at ConfigureISDP, which compacts before it sizes the new profile, when room runs short, and at the deletion of
a platform file, an area or a profile. Until then the declared figure can be lower than what a download gets.
<!-- core/src/rsp_session.c:1193 urdos_platform_reclaim --> <!-- core/src/isdr.c urdos EUICCInfo2 '82' -->

## Options that are off by default

**ELF Upgrade.** MANAGE ELF UPGRADE of GP Amendment H is off in every default build: INS `EA` answers `6D00` and the Card
Capability Information carries no tag `89`. Its code is in a cross build only with `-Delf_upgrade=true`, and switched on, a
remote request is refused `6982` ([UX-09](../register/ux-09-elf-upgrade.md)).

**TLS 1.0 and 1.1 for the web server.** Off by default, switched on with the option `scws_tls_legacy`
([UD-04](../register/ud-04-scws-tls-12.md)).

## What the OS update keeps and erases

**The OS update.** An update of the card OS ends in a factory reset. The EID with its keys and certificates is kept and every counter goes back to 0; a flag in the signed
image keeps the installed profiles, with the counters of what is kept unchanged. An update, a reflash, a deletion or a termination is taken only when signed by the
operational key that the owner's root key (bound at the first install) authorised; the root key signs only rotations and recovery. No key held at the firmware level reads
or overrides anything inside a security domain, so a lost domain key cannot be recovered from the firmware.

## Smaller limits that decisions set

**Tuak.** The card runs a key of 128 or 256 bits, MACs of 64 bits, CK and IK of 128 bits and a RES of 32, 64 or 128 bits; a
profile that asks for longer values is refused at installation, as TS 33.102 allows only these sizes.

**BER-TLV files.** A BER-TLV file with a maximum is made at that size. A file without a maximum grows into the card's free
memory, as TS 102 222 v17.1 clause 6.3 lets it, under the power-cut rules every write keeps; the card's free memory is its
one limit.

**One RSP session at a time.** The card has no clock for the terminal's RSP session: a terminal that opens one and
never ends it holds the IPAe's polls until it ends it, opens another, or the card is reset
([UD-05](../register/ud-05-rsp-one-session.md)).

## Left out, by decision

UrdOS leaves out what needs other hardware or is legacy: contactless, an integrated eUICC, tamper and side-channel resistance, single DES (triple DES is kept for SCP80 and the DAPs), SM2 to
SM4, SGP.02 M2M, CDMA and CSIM, MULTOS, Inter-Chip USB and the separate 2G SIM application. The Java Card packages for contactless are refused at load with that reason. The rows are on the area
pages.
