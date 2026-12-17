---
title: "Remote management"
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

# Remote management

## SMS-PP data download and secured packets

SMS-PP data download is in the card (`URDOS_HAS_SMS_PP_DOWNLOAD` 1, `core/include/urdos/features.h`), so EF.UST service
28 is kept when a profile is installed. ENVELOPE `D1` goes to `urdos_ota_sms_pp` (`core/src/ota.c`): only PID `7F` and
DCS class 2 data are taken, a concatenated message of up to 5 segments. Anything that is not a valid Command Packet
(another PID or DCS, a TPDU that does not read, no receiver for the TAR, failed security checks) answers `90 00` with no
response (TS 31.115 clause 4.2). `9300` while an earlier packet's Proof of Receipt or actions are owed. A toolkit
applet that is the receiver of its TAR answers `6F XX` or `93 00` as the ENVELOPE's status with no Response Packet, the
counter not written after `93 00`; a packet stored in EF SMS, over Cell Broadcast or over USSD reaches it too
([UX-49](../register/ux-49-formatted-and-linked-messages.md)).

Checks of a packet: AES, or triple DES of two or three keys for a key set that holds triple DES keys ([UX-38](../register/ux-38-triple-des-backward-compatibility.md); single DES is refused), key versions 1 to 15, a counter mode with CC or ciphering, the receiver's
Minimum Security Level (PoR status `0A`), the counter (`02` low, `03` high, `04` blocked), written before the packet
is processed (for a toolkit applet's packet after the applet ran, in the same command). The counters are kept per security domain, key version and TAR
([UD-03](../register/ud-03-ota-counters-per-tar.md)). The SPI, KIc and KID a receiver expects come from its key set and
Minimum Security Level in the profile; there is no fixed default. The PoR follows the sender's SPI2; at most 128 octets
ride the RP-ACK, a longer one goes by SEND SHORT MESSAGE.

Receivers by TAR (`core/src/ota.c`, `core/src/rfm.c`): range receivers, the ISD-R at `00 00 01` when the image gives it
key sets ([UX-12](../register/ux-12-isd-r-key-sets.md)), the profile's RFM instances, LwM2M (`B2 02 03`, [UD-35](../register/ud-35-lwm2m-smartcard-end-point.md)), the SCWS
(`B2 01 01`), toolkit applets' TARs, the MNO-SD at `00 00 00` or `B2 01 00`, supplementary domains, and `B2 02 00`.

## PUSH

The BIP agent is in every default build, so a PUSH (TS 102 226 v19 clause 9) in a script to the MNO-SD or a domain is
carried out: the agent opens the BIP channel, the CAT_TP link or the TCP connection the PUSH asks for, and the Proof
of Receipt carries its answer ([BIP and OTA](flows/bip-ota.md)). A build that leaves the agent out answers `6D00` to a
PUSH in a script (`core/src/rfm.c` `push_taken`).

## Remote file management

RFM instances come from the profile; none are present by default. A script takes the 19 commands of TS 102 226 v19 Table
7.1, CREATE, DELETE and RESIZE FILE among them; others `6D00`. Access conditions are the instance's access domains. A
script's Immediate and Error Actions (DISPLAY TEXT, PLAY TONE, REFRESH in any mode) are issued when the terminal's
profile offers them.

## SCP80, SCP81, SCP03

| Channel | In the default build |
|---|---|
| SCP80 | wherever a profile installs an AES key set |
| SCP81 | the OS holds the session engine as the security domain's service (BIP, TLS-PSK with the domain's keys, HTTP, DNS, retries). A session starts on a triggering message, or when the polling applet in the profile's MNO-SD asks for one; the applet is the profile owner's, installed and deleted with the profile and live only while it is enabled ([UX-23](../register/ux-23-scp81-agent-applet.md), [UX-28](../register/ux-28-applet-scaffolding.md)) |
| SCP03 | S8 or S16; `i` values `00 10 20 30 60 70` and each with b1 set (S16), from the domain's install parameter `81`; needs key sets in the domain. The ISD-R has SCP03 only with `[[isd_r.keys]]` |
| TS 102 484 secure channel | not claimed in the default build: its ATR does not announce the secure channel, and MANAGE SECURE CHANNEL and TRANSACT DATA are answered `6D00`. A build whose features claim it announces it in the ATR (TB3 b4) and handles both |

No key held at the firmware level, the OS image signing key included, reads or overrides anything inside a security
domain.
