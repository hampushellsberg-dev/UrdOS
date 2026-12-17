---
title: "Flow: SMS-PP download, SCP80, PUSH and CAT_TP"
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

# Flow: SMS-PP download, SCP80, PUSH and CAT_TP

**Starts it**: a server's short message of class 2 with PID `7F`, delivered by the terminal as ENVELOPE SMS-PP
download. **Clauses**: TS 31.111 v19.4 clause 7.1.1 (SMS-PP data download); TS 31.115 v19 (the secured packet over
SMS, the Proof of Receipt); TS 102 225 v19 (the Command and Response Packet, the counters, Table 5 status codes); TS 102
226 v19 (remote management, clause 9 PUSH and the BIP agent, Table 9.1); TS 102 127 v15.0.0 (CAT_TP); TS 102 223 v18.3
clause 6.4.27 onward (OPEN CHANNEL and the channel commands). The HTTP administration session that SMS-PP can trigger is
on [its own page](http-admin.md); what a script does with files and applications is on [RFM and RAM](rfm-ram.md).

## Sequence

```mermaid
sequenceDiagram
    participant T as Terminal
    participant C as Card (the OS)
    participant R as Receiver (RFM instance, MNO-SD, ISD-R)
    T->>C: 80 C2 00 00 Lc D1 .. 06 address 0B SMS-DELIVER (PID 7F, DCS class 2, UDH 70 00)
    Note over C: header, TAR, keys, MSL, counter, CC, decipher
    C->>R: the script (compact or expanded)
    R-->>C: number of commands run, last status, its data
    alt PoR in the RP-ACK (at most 128 octets)
        C-->>T: 61 XX, then 02 71 00 .. PoR, 90 00
    else PoR by SMS-SUBMIT, or response over 128 octets
        C-->>T: 91 LL (RP-ACK says 0B where a PoR was due)
        T->>C: 80 12 00 00 LL (FETCH)
        C-->>T: D0 .. SEND SHORT MESSAGE .. 90 00
        T->>C: 80 14 .. TERMINAL RESPONSE
        C-->>T: 90 00
    else no PoR asked, or an error that is never answered
        C-->>T: 90 00
    end
```

## The ENVELOPE and the Command Packet

`80 C2 00 00` Lc with tag `D1`: the card reads the Address (`06`) and the SMS TPDU (`0B`)
<!-- core/src/ota.c:1794 urdos_ota_sms_pp -->. It takes only PID `7F` with a class 2 DCS
<!-- core/src/ota.c:62 PID_DATA_DOWNLOAD -->, a user data header with IEI `70` (Command Packet) or `71` (a Response
Packet to a packet the card sent) <!-- core/src/ota.c:64 IEI_COMMAND -->, and concatenation with IEI `00` or `08` up to
5 segments <!-- core/include/urdos/ota.h:75 URDOS_OTA_SEGMENTS_MAX -->. Each segment but the last is answered `90 00`.

The Command Packet header (TS 31.115 v19 Table 1): CPL, CHL, SPI1, SPI2, KIc, KID, TAR, CNTR, PCNTR, RC/CC/DS. The card's
checks, in order <!-- core/src/ota.c:1547 take_packet -->:

1. A header that does not read, a DS checksum, or a reserved PoR coding: discarded.
2. Response security inconsistent with the command's (clause 5.1.1); a PoR asked without a CC: discarded.
3. The receiver by TAR, in this order: the build's list, range receivers, the ISD-R at `000001` (only with ISD-R key
   sets in the image, [UX-12](../../register/ux-12-isd-r-key-sets.md)), an RFM instance of the profile, the LwM2M
   application `B20203`, the SCWS `B20101`, a toolkit applet's TAR, then the MNO-SD at its TARs. No receiver: discarded,
   never answered.
4. AES only, key versions 1 to 15, both versions alike; a counter mode `10` or `11` with a CC or ciphering.
5. The receiver's minimum security level, from its MSL's Minimum SPI1 <!-- core/src/ota.c:296 level_sufficient -->.
6. The keys, the CC, deciphering, then the counter <!-- core/src/ota.c:382 counter_status -->: at or below the stored
   value `02`, not exactly one higher when SPI1 asks it `03`, the stored value at its maximum `04`. Counters are kept per
   security domain, key version and TAR ([UD-03](../../register/ud-03-ota-counters-per-tar.md)).

## The Proof of Receipt

The PoR follows SPI2: none, on error only, or always <!-- core/src/ota.c:574 deliver -->. It goes in the RP-ACK when it
fits 128 octets <!-- core/src/ota.c:93 ACK_MAX -->; when SPI2 asks for SMS-SUBMIT, or it does not fit, the card
owes a SEND SHORT MESSAGE, in one SM or concatenated, and an RP-ACK PoR then carries status `0B`. It is ciphered only
when SPI2 asks and the command was ciphered with a CC. While a PoR or an action of the last packet is owed, every new
SMS-PP, Cell Broadcast or USSD download answers `9300` <!-- core/src/ota.c:1814 URDOS_SW_TOOLKIT_BUSY -->.

| PoR status (TS 102 225 v19 Table 5) | Sent | Source |
|---|---|---|
| `00` PoR OK, `02` CNTR low, `03` CNTR high, `04` CNTR blocked, `07` insufficient memory, `0A` insufficient security level, `0B` response by SMS-SUBMIT | yes | <!-- core/include/urdos/ota.h:127 URDOS_OTA_STATUS_TABLE --> |
| `01` RC/CC/DS failed, `05` ciphering error, `06` unidentified security error, `09` TAR unknown | never over SMS-PP: the sender is not authenticated | <!-- core/include/urdos/ota.h:129 RC_CC_DS_FAILED --> |

## PUSH and CAT_TP

PUSH (`80 EC 01` P2, TS 102 226 v19 Table 9.1) is a command inside a script to the MNO-SD or a domain (not an RFM instance, not the ISD-R) <!--
core/src/rfm.c:519 push_command -->. The BIP agent that carries it out is in every default build, so a PUSH is carried out and its Proof of Receipt sent
([UX-27](../../register/ux-27-bip-agent-and-event-list.md)). A build that leaves the agent out answers `6D00`, an instruction the session does not know
<!-- core/src/rfm.c:498 push_taken -->. P2 `01` asks a BIP channel, `02` a CAT_TP link on it, `03` a TCP connection, `04` the identification <!--
core/include/urdos/bip.h:324 URDOS_BIP_PUSH_OPEN -->.

```mermaid
sequenceDiagram
    participant S as Server (over SMS)
    participant T as Terminal
    participant C as Card (the OS)
    participant B as BIP agent
    S->>T: SMS-PP with a script: 80 EC 01 01 (PUSH, open BIP channel)
    T->>C: ENVELOPE D1 ..
    C->>B: urdos_bip_push
    C-->>T: 91 LL (the PoR waits for the agent)
    T->>C: FETCH
    C-->>T: OPEN CHANNEL (bearer, buffer, transport) 90 00
    T->>C: TERMINAL RESPONSE (channel status, bearer, buffer)
    C-->>T: 91 LL
    Note over C,B: P2 02, CAT_TP SYN over SEND DATA, SYN-ACK by Data available and RECEIVE DATA
    Note over T,C: Data available 09 and Channel status 0A were asked in the first SET UP EVENT LIST
    T->>C: FETCH
    C-->>T: SEND SHORT MESSAGE (the PoR with the PUSH answer) 90 00
```

`urdos_bip_push` checks P1 `01` and P2 `01` to `04` (`6A86`), the objects (`6A80`), that the agent is free (`6F00`)
and that the terminal offers OPEN CHANNEL (byte 12 b1); without it the answer is `6F00` with Result `30`, beyond the
terminal's capabilities <!-- core/src/cattp_link.c:590 urdos_bip_push -->. The PoR waits for the agent only when the
PUSH is the script's last command and a PoR is asked <!-- core/src/ota.c:1010 defer_push -->. A CAT_TP link takes its
initial sequence number and port from the card's random numbers and its PDU size from the channel's buffer
<!-- core/src/cattp_link.c:643 urdos_cattp_init -->; a failure answers `01` SYN sent failed, `02` SYN-ACK not received,
`03` ACK sent failed <!-- core/include/urdos/bip.h:329 URDOS_BIP_PUSH_SYN_SENT_FAILED -->.

The agent asks Data available `09`, Channel status `0A` and Local connection `0D`
<!-- core/src/cattp_link.c:1084 agent_events -->; the first two are among the card's own session events of every
TERMINAL PROFILE, and each channel event goes to the owner of its channel <!-- core/src/toolkit.c:2706 channel_owner -->
([toolkit session](toolkit-session.md)).

## Status words

The ENVELOPE's own answers; what each command of the script answered goes inside the PoR, not in SW1 SW2.

| Answer | When | Source |
|---|---|---|
| `90 00` with no data | not a data download, bad TPDU or header, no receiver, security checks failed, no PoR asked, a segment before the last | <!-- core/src/ota.c:1833 PID_DATA_DOWNLOAD --> |
| `61 XX` then the PoR, `90 00` | a PoR in the RP-ACK | <!-- core/src/ota.c:615 ACK_MAX --> |
| `9300` | a PoR or an action of the previous packet still owed | <!-- core/src/ota.c:1814 URDOS_SW_TOOLKIT_BUSY --> |
| `91 LL` | a SEND SHORT MESSAGE or an action is now pending | <!-- core/src/proactive.c:163 urdos_proactive_status --> |
| `6700`, `6A86` | ENVELOPE length or P1 P2 | <!-- core/src/terminal.c:156 URDOS_SW_INCORRECT_P1P2 --> |
| `6500` | the store failed after a PIN command of the script had counted | <!-- core/src/card.c:1489 URDOS_SW_EXEC_MEMORY_CHANGED --> |

## What the card keeps

| Where | What |
|---|---|
| store | the counter per domain, key version and TAR, written before the script runs; what the script changes |
| RAM | segments of a concatenated message, the owed PoR and actions, the BIP agent's channel and CAT_TP state; all cleared at a reset |

## Tests that walk it

| Test | What it holds |
|---|---|
| `tests/test_ota.c` `test_ota_tables`, `test_storage_does_not_hold`, `test_concatenated_por`, `test_waits_for_the_slot`, `test_owed_receipt_ends` | the packet checks, the PoR, `9300` |
| `tests/test_ota_counter.c` `test_per_tar`, `test_values`, `test_full` | the counters |
| `tests/test_rfm.c` `test_secured`, `test_concatenated` | secured scripts end to end |
| `tests/test_ota_gaps.c` `test_a233_push`, `test_a233_unlisted`, `test_a233_table` | PUSH with the agent, and `6D00` in a build without it |
| `tests/test_bip_channels.c` `test_push_cattp`, `test_push_rules`, `test_push_no_answer`, `test_push_tcp_ota` | PUSH, CAT_TP, TCP |
| `tests/cattp_peer.py` with `urdos-cattp-drive` | CAT_TP against a second implementation |
| `tests/test_ts103481_622.c` `case_6_2_2_1` and the cases after it | TS 103 481 v16.6 clause 6.2.2 cases |
